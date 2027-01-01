Shared WireGuard configuration corpus. `tests/run_vpn_config_tests.py` and
`native/wireguard_sidecar/config_test.go` both require the verdicts in
`manifest.json`, so the app's import check and the sidecar accept exactly the
same files. Keys are fixed test byte patterns, not credentials.
