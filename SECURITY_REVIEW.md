# At-Rest Security Review — `dalshamaa/play-billing-samples`

**Branch:** `cursor/at-rest-security-review-3243`
**Scan date:** 2026-05-10
**Scope:** Full codebase review (ClassyTaxiServer, ClassyTaxiAppKotlin, ClassyTaxiJava, TrivialDrive*, PlayBillingCodelab)

## Finding Summary

| Severity | Count |
|----------|-------|
| HIGH     | 1     |
| MEDIUM   | 2     |

---

## Finding 1 — HIGH: Subscription Transfer Allows Any Authenticated User to Steal Another User's Subscription

**Location:** `ClassyTaxiServer/src/controller/functions/subscription.ts:147-174` (callable), `subscription.ts:185-216` (HTTP v2), `ClassyTaxiServer/src/play-billing/PurchasesManager.ts:419-432`

**Description:**
The `subscription_transfer` and `subscription_transfer_v2` endpoints allow any authenticated user to reassign any active subscription to their own account by providing the target subscription's purchase token. The server verifies the purchase token is valid with the Google Play Developer API but performs no ownership authorization check — it does not verify that the calling user is the current owner of the subscription being transferred.

**Impact:**
An attacker with a valid Firebase Auth account can steal any other user's active subscription by calling the transfer endpoint with the victim's purchase token. The victim loses access to premium content and subscription entitlements. This is a broken access control / IDOR vulnerability that enables subscription theft across user accounts.

**Verified:** true

**Attack Path:**
1. Attacker creates or uses any Firebase Auth account to authenticate against the backend.
2. Attacker obtains a victim's purchase token. Purchase tokens are exposed to clients via the `subscription_status` / `subscription_status_v2` endpoints (the `SubscriptionStatus` DTO includes `purchaseToken` at `SubscriptionStatus.ts:37`), and are also logged in server-side Cloud Functions logs (`PurchasesManager.ts:236-297`). Tokens could also be captured from a shared device or network traffic.
3. Attacker calls `subscription_transfer` (callable) with `{ product: "<product_id>", token: "<victim_purchase_token>" }` or `subscription_transfer_v2` (HTTP) with `{ product: ..., purchaseToken: "<victim_token>" }` and their Firebase ID token in the `X-FireIDToken` header.
4. The server calls `PurchasesManager.transferToUserAccount()` which: (a) validates the token with Google Play API (`queryPurchase`), then (b) calls `forceRegisterToUserAccount(purchaseToken, attackerUid)` which directly executes `this.purchasesDbRef.doc(purchaseToken).update({ userId: attackerUid })`.
5. The Firestore purchase record's `userId` is overwritten to the attacker's UID. The attacker now owns the subscription; the victim's entitlement checks will fail.

**Evidence:**
- `ClassyTaxiServer/src/controller/functions/subscription.ts:147-174` — `subscription_transfer` only calls `verifyAuthentication`, no ownership check
- `ClassyTaxiServer/src/play-billing/PurchasesManager.ts:419-432` — `transferToUserAccount` calls `forceRegisterToUserAccount` without any ownership validation
- `ClassyTaxiServer/src/play-billing/PurchasesManager.ts:367-376` — `forceRegisterToUserAccount` blindly updates `userId`
- Compare with `registerToUserAccount` (`PurchasesManager.ts:382-417`) which properly checks `purchase.userId` and rejects if already owned
- `ClassyTaxiServer/src/model/SubscriptionStatus.ts:37` — purchase tokens are returned to clients

**Remediation:**
Add an ownership verification check to `transferToUserAccount` that requires either: (a) the calling user is the current owner of the subscription, (b) the original owner has explicitly consented to the transfer via a time-limited transfer code, or (c) the endpoint requires admin-level privileges. Example fix:

```typescript
async transferToUserAccount(packageName: string, product: string, purchaseToken: string, productType: ProductType, userId: string): Promise<void> {
  try {
    const purchase = await this.queryPurchase(packageName, product, purchaseToken, productType);

    // Verify the calling user is the current owner before allowing transfer
    if (purchase.userId && purchase.userId !== userId) {
      const libraryError = new Error('Only the current subscription owner can initiate a transfer');
      libraryError.name = PurchaseUpdateError.CONFLICT;
      throw libraryError;
    }

    await this.forceRegisterToUserAccount(purchaseToken, userId);
  } catch (err) {
    const libraryError = new Error(err.message);
    libraryError.name = PurchaseUpdateError.INVALID_TOKEN;
    throw libraryError;
  }
}
```

**PoC Video Notes:** Video not feasible — exploiting this requires a live Firebase project with active Google Play billing subscriptions and two authenticated user accounts. The attack can be demonstrated by making an authenticated HTTP request to the `subscription_transfer_v2` endpoint with another user's purchase token.

---

## Finding 2 — MEDIUM: Firebase Auth ID Token Leaked in Error Responses and Server Logs

**Location:** `ClassyTaxiServer/src/controller/shared.ts:81`

**Description:**
When Firebase Auth ID token verification fails (e.g., expired or malformed token), the full JWT token string is included in the `HttpsError` message: `'Invalid ID Token: ' + idToken`. This error message is returned in HTTP responses to clients and logged to Cloud Functions server-side logs.

**Impact:**
Firebase Auth ID tokens (JWTs with 1-hour validity) appear in server-side logs and error monitoring systems. An attacker with access to Cloud Functions logs or error tracking tools (e.g., Sentry, Datadog) could extract valid tokens and replay them to impersonate users within the token's remaining validity window.

**Verified:** true

**Attack Path:**
1. A legitimate user's request fails token verification (e.g., token expired during transit, clock skew).
2. The server constructs an error message containing the full JWT: `throw new functions.https.HttpsError('permission-denied', 'Invalid ID Token: ' + idToken)`.
3. This error message is: (a) returned in the HTTP response body via `sendHttpsError`, and (b) logged to Cloud Functions logs.
4. An insider or attacker with log access extracts the token from logs.
5. If the token is still within its 1-hour validity window, the attacker can replay it against any v2 endpoint by setting the `X-FireIDToken` header.

**Evidence:**
- `ClassyTaxiServer/src/controller/shared.ts:81` — `throw new functions.https.HttpsError('permission-denied', 'Invalid ID Token: ' + idToken)`
- `ClassyTaxiServer/src/controller/shared.ts:145-150` — `sendHttpsError` includes the error message in the response body
- All v2 HTTP endpoints pass auth errors to `sendHttpsError`

**Remediation:**
Remove the token value from the error message. Log a token fingerprint (e.g., first/last few characters) instead of the full token for debugging purposes:

```typescript
.catch((error) => {
  const tokenHint = idToken ? `${idToken.substring(0, 8)}...` : 'empty';
  console.error(`ID token verification failed for token starting with: ${tokenHint}`);
  throw new functions.https.HttpsError('permission-denied', 'Invalid or expired ID token');
});
```

**PoC Video Notes:** Video not feasible — requires a deployed Firebase Functions environment with log access to demonstrate the token appearing in Cloud Functions logs.

---

## Finding 3 — MEDIUM: `acknowledge_purchase` Endpoint Missing Error Handler and Ownership Validation

**Location:** `ClassyTaxiServer/src/controller/functions/subscription.ts:117-142`

**Description:**
The `acknowledge_purchase` HTTP endpoint has two issues: (1) It lacks a `.catch()` handler on the promise chain, unlike all other v2 endpoints. If `verifyFirebaseAuthIdToken` rejects (e.g., missing/invalid token), the promise rejection goes unhandled, causing the Cloud Function to time out and potentially leak internal error details. (2) It performs no ownership check — any authenticated user can acknowledge any subscription by providing its purchase token, regardless of whether they own it.

**Impact:**
(1) Unhandled rejection on auth failures can result in Cloud Function timeouts, 500 errors with potential internal details, and degraded observability. (2) An attacker can acknowledge another user's subscription purchase, which prevents the automatic refund that Google Play issues for unacknowledged purchases within 3 days. This effectively locks the victim into a charge they may have intended to dispute.

**Verified:** true

**Attack Path:**
1. Attacker authenticates with any Firebase Auth account.
2. Attacker calls `acknowledge_purchase` with `{ product: "<any>", purchaseToken: "<victim_token>" }` and their own valid `X-FireIDToken` header.
3. The server verifies the attacker's auth token (authentication, not authorization), then passes the victim's purchase token directly to `playBilling.purchases().acknowledgePurchase()`.
4. The Google Play Developer API acknowledges the purchase, preventing automatic refund.
5. Separately, if an unauthenticated request is made, the missing `.catch()` handler causes an unhandled rejection — the HTTP response hangs until Cloud Functions timeout.

**Evidence:**
- `ClassyTaxiServer/src/controller/functions/subscription.ts:117-142` — no `.catch()` on the promise chain
- Compare with `subscription_register_v2` (line 105-107), `subscription_transfer_v2` (line 213-215), `subscription_status_v2` (line 248-250) — all have `.catch((error) => sendHttpsError(error, response))`
- `subscription.ts:125` — null check only validates `token` and `uid`, not `product`
- No ownership validation before calling `acknowledgePurchase`

**Remediation:**
1. Add a `.catch()` handler consistent with other v2 endpoints.
2. Add ownership validation — verify the authenticated user owns the purchase before acknowledging it.
3. Validate the `product` parameter is not null/undefined.

```typescript
export const acknowledge_purchase = functions.https.onRequest(async (request, response) => {
  return verifyFirebaseAuthIdToken(request, response)
    .then(async (decodedToken) => {
      const product = request.body.product;
      const uid = decodedToken.uid;
      const token = request.body.purchaseToken;

      if (!token || !uid || !product) {
        throw new functions.https.HttpsError('invalid-argument', 'Missing required parameters!');
      }

      // Verify the user owns this purchase before acknowledging
      const purchaseList = await playBilling.users().queryCurrentSubscriptions(uid);
      const ownsPurchase = purchaseList.some(p => p.purchaseToken === token);
      if (!ownsPurchase) {
        throw new functions.https.HttpsError('permission-denied', 'Purchase does not belong to this user');
      }

      await playBilling.purchases().acknowledgePurchase(PACKAGE_NAME, product, token);
      const data = await getSubscriptionsResponseObject(uid);
      response.send(data);
    }).catch((error: functions.https.HttpsError) => {
      sendHttpsError(error, response);
    });
});
```

**PoC Video Notes:** Video not feasible — requires a deployed Firebase Functions environment with active Google Play billing subscriptions.
