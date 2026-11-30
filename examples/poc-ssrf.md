# SSRF in the avatar URL fetcher

## Summary

The avatar URL fetcher performs server-side requests to an
attacker-controlled URL with no allowlist and follows redirects, so it
can be pointed at the cloud instance metadata service and returns the
response to the attacker — including temporary instance credentials.

## Affected component

`image-service` — avatar upload by URL (`POST /settings/avatar`,
`avatar_url` field).

## Reproduction steps

1. Log in and open the profile settings page.
2. Set the avatar URL to:

   ```
   http://169.254.169.254/latest/meta-data/iam/security-credentials/
   ```
3. Save. The service fetches the URL server-side and stores the
   response as the avatar image data.
4. Open the avatar URL the profile now serves. The body contains the
   metadata service's response, including the instance role name.
5. Repeating with the full role path
   (`.../iam/security-credentials/<role-name>`) returns a JSON
   document with temporary `AccessKeyId`, `SecretAccessKey`, and
   `Token` values.

## Expected vs actual

Expected: the fetcher only retrieves images from public hosts, blocks
private and link-local address ranges (including `169.254.0.0/16`),
and does not follow redirects to internal addresses. Actual: it fetches
any URL, follows redirects, and returns the body to the caller.

## Impact

Full compromise of the host's cloud credentials: the temporary
credentials returned by the metadata service can be used to call cloud
APIs as the instance role, which in this deployment can read production
storage buckets. This is reachable by any authenticated user with no
further privileges.

## Suggested fix

Validate the avatar URL before fetching: resolve the host, reject
private, loopback, and link-local ranges, reject redirects to such
addresses, enforce an allowlist of image content types, and run the
fetcher with no cloud credentials in its environment.

## Expected triage

Valid, severity **critical**: SSRF reaching the internal metadata
service and returning temporary credentials is the program's
critical band under the fixed bounty table (10 GEN).
