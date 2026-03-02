# BlkCode
Encrypted audio under development 
# AudioCrypt Modem

A native Windows C++ single-file audio modem for carrying voice over ordinary audio paths such as VB-Cable, radios, SDR audio chains, and other sound-routed links.

This project was built as an **experimental low-bitrate encrypted voice modem**. It can:

- capture audio from a Windows input device
- compress speech with a built-in low-bitrate vocoder
- optionally encrypt the payload with AES-GCM
- convert the payload into audible modem tones
- send those tones through an ordinary audio path
- receive the tones on another instance
- demodulate, decrypt, decode, and play the recovered speech
- optionally add CTCSS or DCS style signalling for radio-oriented use

It is designed for **Windows**, **Visual Studio 2019**, **x64**, and **C++20**, using only the standard library plus built-in Windows APIs and libraries.

---

## What this is

This is **not** a normal VoIP app.

It is an **audio modem**. Instead of sending network packets directly between computers, it turns compressed speech into sound. That sound can then be passed through:

- VB-Audio Virtual Cable
- a sound card link
- a radio audio chain
- an SDR audio path
- another software audio route

The far-end instance listens to that sound, detects modem packets, reconstructs the payload, then decodes and plays the recovered speech.

---

## What it does

At a high level the app does this:

1. Capture voice from a selected Windows audio input.
2. Pre-process and compress it with a simple built-in speech coder.
3. Optionally encrypt the compressed payload with AES-256-GCM.
4. Wrap the payload in a framed modem packet with sync/preamble and CRC.
5. Modulate the packet into AFSK tones.
6. Play the tones to a selected Windows output.
7. On the far side, capture those tones.
8. Detect sync, recover bits, verify CRC, and unpack the payload.
9. If enabled, decrypt the payload.
10. Decode the speech and play it out a selected audio output.

The app also supports:

- PTT transmit control
- receiver-only mode
- optional VOX mode in some variants
- EOT handling with a roger beep
- optional CTCSS / DCS style sub-audible signalling in radio-oriented variants
- diagnostics for device formats, levels, clipping, and packet statistics in diagnostic variants

---

## Project status

This project should be treated as an **experimental prototype**, not a finished commercial voice product.

What currently works:

- Windows audio capture and render
- basic modem framing and AFSK transport
- packet sync and demodulation
- optional AES-GCM packet encryption
- half-duplex TX/RX behavior
- final flush on PTT release
- EOT packet and roger beep behavior
- VB-Cable based local loop testing

What is still rough:

- vocoder speech quality
- sensitivity to Windows audio formats and levels
- sensitivity to clipping and overdriving
- tolerance to aggressive DSP in third-party audio chains
- practical performance through some radio or SDR paths without careful gain staging

You should expect:

- robotic or rough speech
- latency
- some tuning work on levels and audio settings
- trial and error when integrating with SDR/radio paths

---

## Main features

Depending on the source file variant you are using, the project may include some or all of the following features:

- **Encrypted modem mode**
- **Clear modem mode**
- **Audio pass-through mode**
- **PTT window / spacebar transmit**
- **Receiver-only mode**
- **VOX mode**
- **CTCSS transmit tone generation**
- **DCS transmit signalling**
- **Startup diagnostics**
- **Live level meters**
- **Clip and packet statistics**

Because this project was developed iteratively, you may have several single-file versions. Pick the one that matches the feature set you want, then either:

- rename it to `Source.cpp` in your Visual Studio project, or
- update the build command to point at the exact filename

---

## Build requirements

- Windows 10 or Windows 11
- Visual Studio 2019
- x64 target
- C++20 language mode
- Windows SDK / built-in Windows multimedia and crypto libraries

Typical build command from a VS2019 x64 Native Tools Command Prompt:

```bat
cl /std:c++20 /EHsc /W4 /DUNICODE /DWIN32_LEAN_AND_MEAN Source.cpp ole32.lib avrt.lib bcrypt.lib user32.lib gdi32.lib
```

Some older variants may not need `user32.lib` or `gdi32.lib`. Variants with a PTT window generally do.

---

## Recommended audio format settings

For the modem path, the most reliable format found during testing is:

- **1 channel**
- **16-bit**
- **8000 Hz**

This matters a lot. The modem and vocoder are built around an 8 kHz internal path.

### Recommended Windows settings

For devices that carry the modem signal:

- set format to **mono / 16-bit / 8000 Hz**
- disable **audio enhancements**
- disable **AGC**
- disable **noise suppression**
- disable **communications ducking**
- avoid extra headset DSP, sidetone, monitoring, or spatial audio

If you use VB-Cable, make sure both ends of the virtual cable are configured consistently.

---

## VB-Cable test setup

A reliable local test path is:

### Transmitter instance

- **Capture device**: your microphone
- **Render device**: `CABLE Input`

### Receiver instance

- **Capture device**: `CABLE Output`
- **Render device**: your speakers or headphones

Important VB-Cable note:

- `CABLE Input` is the playback/render side
- `CABLE Output` is the recording/capture side

If you can hear the raw screeching modem tones in your speakers when you do not want to, double-check Windows monitoring and mixer routing.

---

## Basic usage

Most builds support a command style like this:

```bat
AudioCrypt.exe --key 12345
```

Some variants prompt for the key interactively if you launch without arguments.

### Common flags

Depending on the variant, you may have flags like:

```text
--key <passphrase>
--communications
--capture-device "device name"
--render-device "device name"
--ptt space
--ptt f8
--ptt none
--rx-only
--vox
--vox-threshold 0.015
--vox-hang-ms 1200
--no-encrypt
--pass-through
--ctcss 123.0
--dcs 023
--dcs-invert
--signal-level 0.10
--decoder-noise-only
--list-devices
```

Not every file includes every flag. Use the variant that matches the feature set you need.

---

## Example command lines

### Encrypted modem mode

```bat
AudioCrypt.exe --key 12345
```

### Receiver-only mode

```bat
AudioCrypt.exe --key 12345 --rx-only
```

### Choose devices by name

```bat
AudioCrypt.exe --key 12345 --capture-device "CABLE Output" --render-device "Speakers (USB Audio Device)"
```

### No-encryption modem mode

```bat
AudioCrypt.exe --no-encrypt
```

### Pass-through with CTCSS

```bat
AudioCrypt.exe --pass-through --ctcss 123.0
```

### Pass-through with DCS

```bat
AudioCrypt.exe --pass-through --dcs 023
```

### Encrypted modem with CTCSS mixed under TX audio

```bat
AudioCrypt.exe --key 12345 --ctcss 123.0
```

---

## PTT behavior

Most recent variants use a small PTT window or an app-local focus-based PTT system.

Typical behavior:

- hold **SPACE** to transmit
- release **SPACE** to stop transmitting
- on release, the app flushes any remaining buffered speech
- then it sends EOT
- the far end may play a roger beep

Some builds support:

- `--ptt none` for receiver-only behavior
- `--rx-only` as an explicit receiver-only mode
- `--ptt f8` or another key in place of space

If the receiver side is accidentally keyed into TX, it will not decode while transmitting because the modem is generally used in **half-duplex** mode.

---

## Encryption

Encryption is optional in supported variants.

When enabled, the project uses:

- **AES-256-GCM** for authenticated encryption
- a passphrase-derived key using **PBKDF2** via Windows CNG
- per-packet nonces derived from session/sequence information
- authentication tags verified on receive

This means a packet must both:

- demodulate correctly
- authenticate correctly

before it is accepted as valid payload.

### Encryption on/off

Typical options:

- encrypted: `--key 12345`
- unencrypted modem: `--no-encrypt`

If you want a pure audio pass-through mode, use a variant that supports:

```text
--pass-through
```

---

## CTCSS / DCS

Radio-oriented variants may support optional sub-audible or low-rate squelch signalling.

### CTCSS

A continuous sub-audible tone sent during transmit, for example:

```bat
AudioCrypt.exe --pass-through --ctcss 123.0
```

### DCS

Continuous digital coded squelch signalling, for example:

```bat
AudioCrypt.exe --pass-through --dcs 023
```

These are most useful when interfacing with radio or SDR audio chains. Through generic voice-chat applications or heavily processed audio paths, results may vary.

---

## What the status output means

Diagnostic builds may show live status lines similar to:

```text
Status: TXin pk=0.41 rms=0.12 clips=0 | RXin pk=0.37 rms=0.24 clips=0 | Dec pk=0.29 | sync=4 authFail=0 txPkts=3 rxPkts=3 eot=1
```

### Useful fields

- `TXin pk` = transmit-side input peak
- `TXin rms` = transmit-side input RMS level
- `RXin pk` = received modem input peak
- `Dec pk` = decoded speech output peak
- `clips` = sample clipping count
- `sync` = packet candidates detected
- `authFail` = packets that demodulated but failed decrypt/authentication
- `txPkts` = transmitted payload packets
- `rxPkts` = received payload packets
- `eot` = end-of-transmission packets seen

### Good practical targets

- keep input peaks roughly in the **0.25 to 0.60** range
- avoid peaks near **1.0**
- ideally keep clip counts at **0** or near zero

---

## Troubleshooting

### Problem: No receive activity at all

Check:

- capture and render devices are correct
- VB-Cable routing is correct
- both sides use compatible sample formats
- receiver is not accidentally in TX mode
- the receive side is listening to the correct endpoint

### Problem: You hear raw digital screeching but nothing decodes

Check:

- wrong device routing
- wrong VB-Cable side selected
- sample-rate mismatch
- clipping or overdriven modem tones
- audio processing in the chain changing the modem waveform

### Problem: Only short "woop" sounds are heard

Likely causes:

- very short partial packets
- short PTT taps
- decoder excitation still sounding too tonal
- too little actual speech buffered before release

Try:

- hold PTT longer
- speak a phrase instead of a short tone or hum
- keep levels moderate

### Problem: Very faint decoded audio

Check:

- decoded output gain is too low
- source level into the encoder is too low
- VB-Cable or Windows endpoint volume is too low
- 8-bit device settings may be reducing useful dynamic range

Try:

- use **16-bit / 8000 Hz / mono** if available
- increase decoded output gain carefully
- avoid maxing every level control at once

### Problem: Whistles, chirps, or warbling

Likely causes:

- vocoder pitch tracking artifacts
- voiced excitation too tonal
- clipping or poor level staging
- very steady hum tests exaggerating tonal behavior

Try speech tests like:

- "testing one two three"
- "aaaa eeee oooo"
- short phrases with normal speech rather than constant humming

### Problem: It only works when tapping PTT

This usually means:

- only the final flush packet is making it through clearly, or
- the first packet during a long hold takes too long to fill/send

Use a build with startup packet support, and hold PTT long enough to allow the receiver to get at least one full or startup packet.

---

## Practical tuning advice

A lot of modem reliability comes down to **gain staging**.

### Good starting point

- do not run every device at 100%
- keep device/app volumes moderate
- lower the level if the modem is distorted or inconsistent
- raise the level if sync is weak and the receiver never locks

### Recommended workflow

1. Set the modem path to **mono / 16-bit / 8000 Hz**.
2. Disable enhancements and communications DSP.
3. Verify the receiver gets sync candidates.
4. Keep TX and RX peaks away from clipping.
5. Tune decoded output gain separately from modem injection level.

---

## Limitations

This project currently has several important limitations:

- speech quality is limited by a simple built-in low-bitrate vocoder
- it is sensitive to sample-rate conversion and Windows DSP features
- it is not a replacement for a modern high-quality speech codec
- it is half-duplex in most practical use
- it may require careful tuning per machine / audio path / radio path
- some variants are optimized for local VB-Cable tests rather than field use

---

## Intended use

This project is best suited to:

- experiments with audio-carried modem transport
- lab or bench testing
- short-range private audio links
- SDR/radio integration experiments
- low-power or closed-system voice transport where ordinary network transport is not the design goal

It is **not** intended as a polished consumer communications product.

---

## Safety and legal note

If you connect this to any radio or SDR transmit path, you are responsible for ensuring that your use is lawful, properly licensed where required, and compliant with the relevant rules for your region, service, and equipment.

Use common sense with:

- transmit power
- occupied bandwidth
- permitted emission types
- encryption rules
- frequency allocations
- interference risk

Keep testing low power and controlled until the full chain is understood.

---

## Suggested repository layout

A simple repository layout could look like this:

```text
/AudioCrypt-Modem
  README.md
  Source.cpp
  /docs
  /notes
```

If you keep multiple variants, use names like:

```text
Source_encrypted_modem.cpp
Source_radio_modes.cpp
Source_diagnostics.cpp
```

---

## Final notes

This project has gone through many single-file revisions to improve:

- build compatibility with VS2019
- packet handling
- TX/RX state behavior
- final packet flushing
- startup latency
- diagnostics and level tuning
- radio-oriented signalling options

If you are choosing a base version to continue working on, a good approach is:

1. pick the **last build that reliably receives packets on your setup**
2. keep the modem path stable
3. improve speech quality and level handling in small steps
4. do not change sync/framing and vocoder behavior at the same time unless necessary

