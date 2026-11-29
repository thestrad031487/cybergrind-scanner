# Security policy

This tool parses files from machines that may be compromised and can change a Windows registry offline, so bugs in it can matter.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting: the Security tab of this repository, then "Report a vulnerability". Don't open a public issue for anything that could hurt someone running the tool, for example:

- a crafted file, hive, task or shortcut that runs code on the scanning host or writes outside the case folder
- a way to make a cleanup leave Windows unbootable, or make `remediate undo` fail
- a way to hide malware from a scan that the checks should catch
- HTML or terminal injection through file or registry names

Include the version (commit hash), how you ran it and, if you can, a minimal sample. Don't send live malware without asking first.

It's a one-person project, so expect a reply within about a week.

## Supported versions

Only the latest commit on `master`.
