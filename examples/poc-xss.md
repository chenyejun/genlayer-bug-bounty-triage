# Stored XSS in the comment thread

## Summary

A stored cross-site scripting vulnerability in the comment form lets an
attacker run JavaScript in the browser of every user who opens the
affected thread, in the victim's own session.

## Affected component

`web-frontend` — comment submission and rendering (`/threads/:id`).

## Reproduction steps

1. Log in as any user and open any public thread.
2. Post a comment with this body:

   ```html
   <img src=x onerror=alert(document.domain)>
   ```
3. Log in as a second user and open the same thread.
4. The payload fires: an alert dialog shows the site's own domain,
   proving script execution in the second user's session.

## Expected vs actual

Expected: comment bodies are rendered as plain text, or markup is
stripped to a safe allowlist before storage. Actual: the raw `<img>`
tag is stored and rendered as HTML for every visitor.

## Impact

An attacker can steal session tokens, perform actions as the victim
(change email, post, delete content), or redirect victims to a
phishing page. The payload is stored once and fires for every visitor,
so a single comment compromises everyone who reads the thread.

## Suggested fix

Render comment bodies as escaped text, or sanitize stored HTML with a
strict allowlist (no event handler attributes, no `<img>` with an
`onerror` handler) and serve the page with a Content-Security-Policy
that disallows inline script.

## Expected triage

Valid, severity **high**: a stored XSS that executes for every reader
of a thread is a textbook high-severity finding under this program's
fixed bounty table (5 GEN).
