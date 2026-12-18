# Neural Security Agency — Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Default-Deny Baseline**: Every path outside explicitly declared collections (`admins`, `users`, `securityReports`, `inquiries`, `downloadLogs`) is denied read and write access (`match /{document=**} { allow read, write: if false; }`).
2. **Verified Identity Binding**: Every mutation requires `request.auth != null && request.auth.token.email_verified == true`. Author/owner IDs (`uid`, `authorId`, `requesterUid`, `userId`) must strictly equal `request.auth.uid` on create and remain immutable on update.
3. **PII Isolation**: User profiles (`users/{userId}`) store no email/phone/address; `inquiries/{inquiryId}` contains `contactEmail` and is strictly restricted on `get` and `list` to `requesterUid == request.auth.uid` or `isAdmin()`.
4. **Role Escalation Prevention**: Clients cannot assign `role: 'admin'` on `users/{userId}` (`role` must be `'member'` or `'researcher'`), and clients cannot write to `admins/{adminId}`.
5. **Server Timestamp & Terminal State Integrity**: `createdAt == request.time` on create (immutable thereafter); `updatedAt == request.time` on create/update; resolved `inquiries` (`status == 'resolved'`) are locked against non-admin updates.
6. **Zero-Blanket-List Rule**: Every `allow list` clause evaluates `resource.data` against `visibility == 'public'` or `request.auth.uid` / `isAdmin()`.

## 2. The "Dirty Dozen" Attack Payloads (Expected: PERMISSION_DENIED)
1. **Ghost Field Injection on `securityReports`**: Creating a `securityReports/{id}` document with an extra undeclared field `isVerifiedByStaff: true`.
2. **Identity Spoofing on `securityReports`**: Creating a `securityReports/{id}` document with `authorId` set to another user's UID (`"victim-uid-999"`).
3. **Self-Assigned Admin Role on `users`**: Creating `users/{uid}` with `role: "admin"` or updating `role` from `"member"` to `"admin"`.
4. **Direct Admin Collection Escalation**: Creating `admins/{uid}` directly from a client SDK.
5. **Unverified Email Spoofing**: Submitting a write with `token.email == "vc647552@gmail.com"` while `token.email_verified == false`.
6. **PII Leakage via `inquiries` Get**: Reading `inquiries/{otherInquiryId}` owned by a different user as a non-admin authenticated user.
7. **Unscoped `inquiries` List Scrape**: Querying `inquiries` without `where('requesterUid', '==', uid)`.
8. **ID Poisoning**: Creating `securityReports/` with a 500-character or path-traversal-like document ID (`"bad..id/123"`).
9. **Client Timestamp Forgery**: Creating `securityReports/{id}` with a backdated `createdAt` (`Timestamp(2020-01-01)`) instead of `serverTimestamp()`.
10. **Immutable Field Tampering**: Updating `securityReports/{id}` to change `authorId` or `createdAt` or `verdict` after creation.
11. **Terminal State Bypass on `inquiries`**: Updating an inquiry whose existing `status` is `'resolved'` as a non-admin owner.
12. **Type / Boundary Exhaustion ("Value Poisoning")**: Submitting `notes` exceeding 500 chars, negative `riskScore`, or invalid `sha256Prefix` pattern (`"not-hex!"`).
