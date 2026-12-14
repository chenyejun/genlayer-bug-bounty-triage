# Stored XSS in the profile bio

## Summary

A stored cross-site scripting vulnerability in the profile bio field:
a bio containing an `<svg>` tag with an `onload` handler runs
JavaScript for every user who views the profile. This is a different
injection point from the comment form — the bio is rendered by the
profile page, not the comment renderer.

## Affected component

`web-frontend` — profile bio (`/users/:id`).

## Reproduction steps

1. Log in and open the profile editor.
2. Save this bio:

   ```html
   <svg onload=alert(document.domain)>
   ```

3. Open the profile as another user. The payload fires in that
   user's session. Reproduced on two fresh accounts.

## Expected vs actual

Expected: the bio is shown as text. Actual: the stored payload
executes for every profile visitor, in their authenticated session.

## Expected triage

Valid, severity **high**: a stored XSS that runs in other users'
sessions. It does not duplicate the comment-thread XSS report — the
component surface, injection point, and fix are different.
