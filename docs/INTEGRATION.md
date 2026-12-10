# Integration Guide (UI rules)

Rules for apps that embed Bonghwa. They follow from `docs/THREAT_MODEL.md`. This guide grows in Phase 3; the rules below are already binding.

## Always visible

- Bonghwa does not replace 119 or 112. Every SOS screen must keep a path to official emergency calls and say to keep trying them.
- If `build_info().authenticated` is false, or an `AppEvent::InsecureBuild` is received, show a persistent warning that messages are not authenticated.

## Received messages

- **Never auto-link URLs, phone numbers, or addresses in STATUS text.** Show text as plain, non-interactive text. Do not render markup. A forged message with a link is the easiest phishing path in a disaster.
- Show STATUS text as untrusted, attributed to "a nearby device", with its age.
- Show a received SOS as "reported by a nearby device", with the age of the beacon and the reported location accuracy. Do not label it "verified" or "confirmed", even when the signature is valid. A valid signature does not mean the emergency is real.
- If an event carries `clock_suspect`, show that the sender's time may be wrong.
- **Late SOS.** `SosReceived { late: true, age_s, .. }` is a verified SOS older than the 20 min relay window (up to `sos_display_window_s`, 60 min by default; the app may lower it). Show it as "signal from N minutes ago", distinct from current SOS. Core did not relay or store it, and a playback of an old recording looks the same, so do not present it as a live emergency. Remove it from the list once `age_s` exceeds the display window, or on `SosCancelled`.
- **A late SOS can arrive again as a new event.** Core remembers a late SOS only through its dedup entry, which expires 30 min (`dedup_ttl_ms`) after it was inserted; a late SOS is never stored. If the same frame is received again after that, it is still within the display window when its age is at most 60 min, and core emits `SosReceived { late: true, .. }` for it once more. With the defaults this happens when the first late display was at an age of 20 to 30 min. If the dedup entry was evicted early (dedup partition full, or the source link at its quota), it can happen sooner and more than once. Each repeat is still neither relayed nor stored, so it reaches one hop only. The app must deduplicate notifications by `(sender, incident_id)` and, when it needs to tell beacons apart, `sos.sos_seq`: a repeat of an incident already shown (or already dismissed by the user) must not raise a new alert.
- **Bound the list of received SOS the app shows and keeps.** Core does not keep a display list. It emits `SosReceived` for every new or newer beacon, including beacons the SOS store refused because a link's quota or the store was full. A key-churning sender can create a new "incident" per frame, up to the per-link critical frame budget (4 per second per link by default). Keep at most a fixed number of incidents (for example 64, the SOS store capacity), evict the oldest by last update, and group by `(sender, incident_id)`.
- Poll events promptly. Core keeps at most `max_pending_events` (1024) events. When the app falls behind it drops STATUS and ACK events first, then link-count events, and SOS and SOS_CANCEL events last (oldest first within a class). `PeersChanged` is coalesced to the latest count.
- **Handle `AppEvent::EventsDropped { count }`.** It means `count` events were lost since the last such marker; the per-class totals are in `Node::dropped_events()`. On receiving it:
  1. Rebuild the SOS list from `Node::stored_sos(now)`: add incidents that are missing, update the ones that are older there. Do not remove incidents the app shows that are absent from the snapshot only because of this; they expire by age as usual.
  2. If `dropped_events().sos` grew, show a non-blocking notice that some SOS updates may have been missed while the app was busy.
  3. STATUS and ACK events are not recoverable. Do not show "no messages" as a fact after a drop.
- Group `AckReceived` and `StatusReceived` by `(sender or from, incident or content)` and ignore repeats. Under spam, dedup entries are evicted early and a replayed ACK or STATUS can be delivered again (`docs/THREAT_MODEL.md`, Replay).
- `first_hop` and `Node::peer_key` come from HELLO, which is not bound to the link before Phase 2 (`docs/THREAT_MODEL.md`, HELLO replay). They may be shown as hints ("probably a direct neighbor") but must not drive any trust, blocking, or safety decision.

## Clock

Core checks every frame's timestamp against the device's wall clock (20 min past, 5 min future). A device whose clock is wrong drops or shows as late what other devices send, and its own frames look stale or future to them. Core does not change relay behavior for this; it only counts.

- `Node::clock_stats()` returns, per message type, how many frames with a valid signature were older than the window (`too_old`, including SOS shown as late), newer than the window (`too_new`), or inside the window but more than 60 s ahead (`ahead_suspect`).
- The app may suggest checking the time settings ("Your phone's time may be wrong; check automatic date and time") when these counts grow for frames from several different senders, for example `too_new` or `too_old` rising while few frames are fresh. One sender with a wrong clock, or an attacker sending old or future frames, also raises them, so treat it as a hint, never as a fact, and never block anything on it.
- The counters are cumulative since the node was created. Compare snapshots over time.

## Acknowledgments

- `ACK/HEARD`: "Your SOS reached N nearby devices." Never "help is coming".
- `ACK/RESPONDER`: "Someone nearby saw your SOS." Never "help is coming" or "rescuer on the way".
- In the `unauthenticated` build, a received `SOS_CANCEL` is shown as "cancel claimed (unverified)" and the SOS stays visible.

## Location

- Ask the user, per SOS, whether to include location. Make the choice visible on the SOS screen.
- Core keeps received SOS and their locations in memory only, for at most 60 minutes (`MAX_SOS_RETENTION_MS`), and never writes them to disk. Do not persist received locations longer than 60 minutes (less if you lower `sos_display_window_s`), and delete them when the incident is cancelled. If the app persists its SOS list across restarts, store no location, or encrypt it and delete it on the same schedule.
- Do not upload received frames or locations anywhere when connectivity returns, unless the user explicitly chooses to share a specific one.
