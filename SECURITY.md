# Security Policy

## Reporting a Vulnerability

Please report vulnerabilities privately, not in public issues:

- Use [GitHub private vulnerability reporting](https://github.com/seawise-io/seawise-client/security/advisories/new), or
- Email support@seawise.io with "Security" in the subject.

Include the Agent version (shown in the web UI under **Settings**), steps to reproduce and the impact you expect. We aim to reply within 3 business days.

## Supported Versions

Security fixes go into the latest 2.x release of the Agent. Update with `docker pull ghcr.io/seawise-io/seawise-client:latest` and recreate the container.

The 1.x client receives security fixes until 30 days after the 2.0 release. Upgrade to 2.x before then; it keeps your pairing, apps and password.
