# OWL CHAT 3.0 incremental release
Deploy with existing Render settings, Python 3.12.10, SECRET_KEY and DATABASE_URL. New tables are created automatically; back up Neon first. Existing message format remains unchanged.
Adds message editing, deletion, personal hiding, stars, search, quoted text replies, profile settings, pinning and blocking. Archive and mute are preference flags only; archived chats remain visible with a label and there are no push notifications. Profile fields are private settings only. Group chat, calls, status, admin, audited encryption and PWA are not implemented. Existing password-encrypted key backup is retained and is not equivalent to WhatsApp security. No live deployment or browser test performed.

## Admin
Set ADMIN_PASSWORD in Render to a strong password of at least 12 characters. Visit /admin directly, username admin. No public link. Admin sessions expire after one hour. Configure external login rate limiting before public use. Existing encryption limitations remain.

Version 3.2: exact username lookup, conversation-only directory, inline encrypted raster image previews, SVG controls. Existing database and environment settings unchanged. Browser and live deployment not tested.

3.3: Adds Identity table automatically, mandatory name and unique Indian mobile on registration, admin account creation and profile editing. Existing accounts can fill missing identity in settings; no forced migration. Admin-created accounts initialize keys at first login; no admin password reset for existing accounts because it can break encrypted backup recovery. Initial passwords known to admin should be changed immediately. No OTP ownership verification. Existing encryption limitations remain.

## 3.3.1 hotfix
Serve the static chat HTML directly rather than parsing CSS as Jinja. Admin template remains dynamic.
