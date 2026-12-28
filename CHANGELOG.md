# Changelog

## Unreleased

Added
* `--video-ease-in <time>` (`ease_in_ms` in a script): spread the packets of the first video frame evenly over that time instead of sending them back to back. Off by default. For paths that drop a new stream which opens with a large burst of full-size packets; every later frame is sent as before.

Fixed
* SRTP receiver: a stream that arrived after the receiver had seen 4,096 streams got no rollover state, so every packet failed authentication once its 16-bit sequence number wrapped (about 22 minutes into a 50 packets-per-second voice flow) and the flow read as 100% loss until it was restarted. A receiver left running for days reached that point. A full table now makes room by dropping the stream that has been silent longest.

Security
* Updated rustls (0.23.46), rustls-webpki (0.103.16), serde_json (1.0.157) and tokio (1.53.3) to the versions that fix known advisories. No code changes.

## 0.2.1

Added
* SRTP on two-way calls (`--bidir`), with a fixed key (`--srtp-key-file`) or a per-call SDES key (`--sip --srtp`). The receiver protects its return stream with the same master key (its own SSRC and rollover counter), and the sender authenticates and decrypts it; return packets that fail authentication are dropped and show as loss. Sizes are counted after decryption, like the forward stream. 
* SRTP flows can be launched on a remote agent (`--agent`): the key travels in the launch message.
* `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull-request templates, Dependabot.
* A release workflow that builds Linux (x86_64, aarch64) binaries and attaches them to a tag's GitHub release.
* CI now also builds the docs with warnings as errors.

## 0.2.0

Added
* G.711 µ-law now matches A-law everywhere: `ulaw`/`alaw` aliases, help and error text, tests for both laws.
* Measured preset `video-1080p60` (60 fps, keyframe every 30 frames, about 2.3 Mbit/s, 1440 B packets).
* Real-link checks: `scripts/monitor-g711-call.sh` (continuous two-way G.711 monitor), `scripts/check-sctp.sh`,
  systemd units, and `docs/real-link-tests.md`.
* Opt-in SRTP, real G.711 audio (`--payload tone|wav:`), SIP/SDP call setup and TLS on the control and log
  channels (all off by default).

Changed
* `rtnp-send` default `--codec` is now `g711` (µ-law) instead of `g711a`.
* Video payloads may be up to 1460 bytes (was 1400).

Removed
* The `fortnite` and `call-of-duty` presets.

The measurement-header version (`proto::VERSION`) is unchanged; mixed 0.1 and 0.2 deployments have not been tested.

## 0.1.0

First public release.
