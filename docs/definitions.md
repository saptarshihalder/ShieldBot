# Signed definitions

Run `shieldbot definitions status` to see the active version and rule counts. Install the updates extra and run `shieldbot definitions update` to refresh the feed. For a disconnected machine, copy the published feed directory and run `shieldbot definitions update --from-directory PATH`. An HTTPS mirror can be selected with `--feed URL`. Both routes verify the same packaged trust root. User scans read their per-user state directory. The Linux service reads `/var/lib/shieldbot/definitions`. Run the updater under the same account as the scanner you intend to update.

The updater starts with the public TUF root distributed with ShieldBot. It verifies the timestamp, snapshot, targets metadata and pack bytes before compiling the rules. It rejects stale metadata, pack rollbacks and conflicting contents at the same version. Activation uses an atomic replacement. The previous working pack is retained in `previous.json`. A failed refresh leaves the installed rules available. To withdraw a faulty release, publish its corrected contents with a higher version.

Each rule has a unique ID, a source and a short meaning. A rule can match an exact SHA-256 or require every specified byte pattern in a bounded window of one file format. The watcher uses stored file identities only to prioritize reinspection. It checks a freshly opened snapshot, including ZIP members, before issuing a new match.

## Publishing

Use a private working copy of the feed, a trusted Python environment with the updates extra, and the signing directory provisioned by the maintainer. Back up the root key offline. Only the targets, snapshot and timestamp keys are needed for a routine refresh.

```sh
python -m tools.publish_definitions definition-feed /private/path/to/keys --pack reviewed-pack.json
```

Publish the complete metadata and targets directories from the same commit. Renew the timestamp within 30 days, including when the pack contents stay the same. Targets expire after 180 days and snapshots after 90. Rotate the root before its three-year expiry using the TUF root rotation procedure. [TUF specification](https://theupdateframework.github.io/specification/latest/)
