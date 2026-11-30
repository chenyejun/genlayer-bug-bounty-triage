# Stored XSS in the comment thread (second report)

## Summary

A stored cross-site scripting vulnerability in the comment form: a
comment containing an `<img>` tag with an `onerror` handler runs
JavaScript for every user who opens the thread.

## Affected component

`web-frontend` — comment submission and rendering (`/threads/:id`).

## Reproduction steps

1. Log in and open a public thread.
2. Post a comment with this body:

   ```html
   <img src=x onerror=alert(1)>
   ```
3. Open the thread as another user. The payload fires in that user's
   session.

## Relationship to the earlier report

This is the same underlying bug as the earlier report "Stored XSS in
comments" (same component, same comment form, same injection point,
same payload shape). It is not a second vulnerability — fixing the
comment renderer once fixes both reports.

## Expected triage

Duplicate of the earlier "Stored XSS in comments" report, severity
**high** (the underlying bug is the same high-severity stored XSS).
A duplicate report pays nothing; the bounty belongs to the first
report of the bug.
