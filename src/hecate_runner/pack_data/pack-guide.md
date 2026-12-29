## Review before use

Read validation.json for the exact synthetic checks. Pending Elastic replay means EQL execution remains unverified. Native EQL rules have no offline Sigma result. Use --lab before assessing them. The files are experimental. The kit creates no SIEM rules. Do not enable customer access or recurring work from a synthetic result.

Use Linux with Python 3.11 or later under a dedicated account. Verify the ZIP digest against the build record. Run the following from the extracted folder.

```bash
python3 -IB pilot.py verify
umask 077
SITE="$HOME/hecate-hunt-review"
mkdir -m 700 "$SITE"
install -m 600 scope.example.json "$SITE/scope.json"
```

Replace the placeholders in the private copy with written authorization references, an explicit UTC start and expiry for both data and access, HTTPS endpoint, tenant-dedicated stream and approved host IDs or one authorized Microsoft 365 organization ID. For AD-02 set the approved SID and IPv4 baseline. For RANS-02 select at least two hosts and 45 minutes. For M365-03 select at least 35 minutes. Copy only approved entries from hunt-options.json. Require event times, stable hosts and full case-sensitive paths. File creation or change must indicate actual writes. Confirm deletion semantics separately. For processes verify direct parent lineage. The pilot groups recovery and lateral movement evidence locally. Preserve sequence order and check both query matches and grouped findings. Check each asset against known positive and benign controls. Stop if any source or coverage is uncertain.

Inspect the offline plan before using an expiring key limited to read and view_index_metadata on the selected target. Store the encoded key in api-key under the private site directory, mode 0600. Use ca.pem there for a private CA. Keep the site and reports out of version control.

```bash
python3 -IB pilot.py plan --site "$SITE"
REV='replace-with-the-reviewed-plan-digest'
python3 -IB pilot.py preflight --site "$SITE" --approve "$REV"
python3 -IB pilot.py run --site "$SITE" --approve "$REV"
python3 -IB summary.py --site "$SITE" > "$SITE/summary.html"
```

Review findings with the asset owner. Treat missing fields, truncation and inconclusive results as gaps. A quiet result applies only to the window and hosts checked. Reports can contain sensitive identifiers. Revoke the key at closure and follow the agreed retention policy.

Recurring execution requires a separate approval and successful preflight and manual run within the last hour. If authorized, run `python3 -IB schedule.py install --site "$SITE" --approve "$REV"` with an active systemd user manager. Check `schedule.py status` with the same site and verify fresh reports. Remove with `python3 -IB schedule.py remove --site "$SITE"` at expiry or rollback. Reports are retained.
