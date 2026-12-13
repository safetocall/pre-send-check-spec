# Security policy

## Scope

- This repository: the psch spec, the Python and TypeScript reference guards, the
  `safetocall-preflight` command, the conformance vectors and `verify_notary.py`.
- The SafeToCall service that the default provider calls (https://safetocall.xyz), including its
  answers, signatures and published proof files.

## How to report

Email **security@safetocall.xyz** (the contact in https://safetocall.xyz/.well-known/security.txt), or hello@safetocall.xyz with the word `security` in the subject. Please include what you
found, how to reproduce it, the version or commit, and what an attacker could do with it.

Please do not open a public issue or pull request for a vulnerability before we have answered.

## What to expect

- We are a small team. We aim to acknowledge a report within **3 working days** and to send an
  initial assessment within **10 working days**.
- We will keep you informed while we work on a fix, and agree a publication date with you. By
  default we publish an advisory after a fix is available, or after 90 days, whichever comes sooner.
- With your permission, we credit you in the advisory.
- **There is no bug bounty.** We do not pay for reports, and nothing in this policy promises a reward.

## Good-faith research

We will not take action against research that stays within these limits:

- test against your own deployment or a local copy, not against funds or contracts you do not own;
- do not degrade the public service (no load tests, no denial of service, respect rate limits);
- do not access, change or keep other people's data;
- give us reasonable time to respond before you publish.

## Findings about other projects

Our tools read public chain data about contracts and keys run by other teams. If we, or you
through our tools, find a weakness in another project's contracts or key setup:

- it goes privately to that project's team, through their own security contact, before anything
  is published;
- our public pages and files carry aggregate counts and published facts, not exploit details;
- we do not publish a protocol's name next to a warning of our own.

## What is not a vulnerability here

- An `allow` for a contract that later turns out to be harmful. The hook is not an audit, and the
  spec lists what it does not cover (`SPEC.md`, section 3 and section 8). Reports that show a
  provider answer was wrong are still welcome as ordinary issues.
- Rate limits on the free tier of the public service.
