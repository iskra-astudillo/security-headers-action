# Security headers check

A GitHub Action that loads one web address and lists which of these headers it does not send: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options (or CSP `frame-ancestors`), X-Content-Type-Options, Referrer-Policy, Permissions-Policy. We make this.

```yaml
steps:
  - name: Security headers
    uses: iskra-astudillo/security-headers-action@v1  # or a full commit SHA
    with:
      url: https://example.com
      fail-on-missing: "false"  # "true" fails the step
```

It runs on your own runner and requests only the address you give (following redirects). It needs no secrets and sends nothing to us. It needs `python3` on the runner (GitHub-hosted Ubuntu runners have it) and uses no third-party packages or actions.

Outputs: `missing-count` and `missing`. By default the step passes even when headers are missing. A bad input or an address that cannot be loaded always fails it.

It checks that headers are present (and that X-Content-Type-Options says `nosniff`), not that their values are strict. A missing header is not by itself proof of a problem.
