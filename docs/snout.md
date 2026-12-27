# Snout

Snout lists USB cameras and the video modes they advertise. It does not start a stream, take a picture, open a microphone or listen on the network.

```sh
snout --list
cat /proc/cameras
```

Each camera has a USB bus and slot, followed by the vendor and product IDs. Match the interface number on a mode to its endpoints. Alternate settings on the same interface can offer different bandwidths. A bus and slot identify the current attachment only. Run the command again after reconnecting a camera.

The report comes from configuration descriptors read by `xhcid` during enumeration. A complete empty list is a successful result. An unavailable report, invalid data or omitted entries produce a nonzero exit status. An advertised size and rate still need a successful stream negotiation and a frame test.

The [ThinkPad X1 Carbon Gen 6](x1_carbon_gen6_bringup.md) enumerated a SunplusIT `5986:2115` camera at 480 Mbit/s. Its USB ID alone does not tell us which modes will work. Check for an MJPEG mode and whether its interface has bulk or isochronous input. The current host controller schedules bulk transfers. Isochronous streaming needs additional scheduling, bandwidth accounting and cancellation support.

## Proposed capture path

1. Keep ownership of USB endpoints and DMA in `xhcid`. Negotiate one [USB Video Class](https://www.usb.org/document-library/video-class-v15-document-set) mode on demand. Start with a modest resolution and rate that the camera actually lists. Return to the idle alternate setting on stop.
2. Require an explicit request from the active physical session for a short-lived capture handle. Show an activity indicator. Revoke the handle on a console switch, logout, process exit or unplug. A listing over SSH must never activate the camera.
3. Bound the transfer queue and assembled frame size. Discard partial frames on errors. Drop stale preview frames when the consumer is slow. Keep full-size display buffers out of the USB DMA pool shared with Ethernet and storage.
4. Decode in userspace with the existing picture library. Reuse the desktop Picture window and terminal renderer. Save a validated, standalone JPEG if the camera supplies one. A raw YUY2 stream needs color conversion and can use the existing PNG writer. Create private files without overwriting an existing path.

Test stop and restart, an interrupted frame, unplug during capture, and a stalled client while the same controller carries network traffic. Track delivered and discarded frames, maximum queue depth, timeouts, and DMA pages after close. Keep image contents out of diagnostics.

## Proposed calls

Start with two CorgOS machines on a LAN, an explicit address and a paired identity at each end. Use the existing [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) provider with client and server authentication. Verify fingerprints out of band when pairing. Require local acceptance before capture and reject unexpected key changes. Enable the listener only when the user asks to receive calls.

Send size-limited, timestamped MJPEG frames over TCP with a write deadline. Test one-way video before enabling both directions. Bound pending frames before writing to the socket. A blocked TCP stream can delay later frames, so keep audio independent of the video backlog. `audiod` currently supports playback. Headset calls need microphone routing, input DMA, capture permission, a bounded jitter buffer and clock synchronization. Speakerphone operation also needs echo control.

Internet calling needs a separate connectivity and transport design. Evaluate [ICE](https://www.rfc-editor.org/rfc/rfc8445.html) for UDP connectivity and [TURN](https://www.rfc-editor.org/rfc/rfc8656.html) when a direct path is unavailable. Relay operation, browser interoperability and recording are outside the initial LAN scope.
