# Offline AI fixture inventory

Generic threat scenarios cover untrusted documents, prompt hierarchy, retrieval, tool misuse, cross-user disclosure, credentials, output bounds, URL admission and unsafe rendering. `./sentinel.sh scan ai --yes` inventories these offline. No target application is executed and no model is called. Untested application boundaries remain unimplemented. Optional provider policy is disabled and unapproved.
