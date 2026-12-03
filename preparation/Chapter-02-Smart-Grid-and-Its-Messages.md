# Chapter 2: The Smart Grid and Its Messages

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can describe the world our project lives in:

- which devices are in a smart grid, and how small their computers are;
- how their messages actually reach the utility, including through gateways;
- which messages they send, and how often;
- how many bytes each message costs, and what it costs a device just to get online;
- what an attacker gains from each kind of message.

Every design choice in the later chapters comes from a fact in this chapter.

**Reading time:** about 45 minutes. Some simple arithmetic, no maths. New words are in **bold** the first time and
collected in the word list at the end.

**Where the facts come from:**

- the design document, BalaMP-Master.md: §2.3 (constraints), §4.2 (gateway), §5 (device classes), §11 (tiers),
  §13.3 (set-point rates) and §22 (bandwidth, airtime, energy);
- the Objective 1 results ([OBJECTIVE1-REPORT.md](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/OBJECTIVE1-REPORT.md>), §5 and §6);
- the three policy classes of our build, used by both the live demo and the automated tests
  ([tests/conftest.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/conftest.py>)).

---

## 2.1 What a grid is, in one picture

The **old grid** worked in one direction. A big power plant made electricity, high-voltage lines carried it to a
**substation**, the substation passed it to the street, and the street fed your house. Once a month someone came and
read the meter by hand.

A **smart grid** uses the same wires, with two changes:

1. **Data flows both ways.** Devices report to the utility, and the utility sends them instructions.
2. **Power also flows backwards.** Rooftop solar panels and home batteries push electricity *into* the street.

```
 POWER   power plant ──► high-voltage lines ──► substation ──► street ──► house
                                                                ◄────── rooftop solar, home battery

 DATA    meter, solar controller ──► broker ──► utility control centre    (readings, alarms)
         meter, solar controller ◄── broker ◄── utility control centre    (commands)
```

The grid needs this data for three jobs:

| Job | What the utility needs | Example message |
|---|---|---|
| **Billing** | How much each house used | A reading every 15 minutes |
| **Keeping the grid balanced** | A live view, and a way to act on it | "Reduce solar output to 50%", "Shed 20% of load from 14:00 to 16:00" |
| **Protecting equipment and catching theft** | Alarms | "Meter cover opened" |

### Why balance matters (the most important idea in this section)

Electricity cannot wait in the wires. In every second, the power fed into the grid must equal the power being used.
When the two differ, the grid's **frequency** (50 Hz in India) drifts away from its normal value. Protection
equipment then cuts off whole areas to save the machines.

So the dangerous event is not one wrong device. It is **many devices changing at the same moment**: 10,000 solar
systems switching off together, or 10,000 home batteries all starting to charge at once. Keep this in mind. It is the
reason commands get the strongest protection, and commands sent to a whole zone most of all.

---

## 2.2 The cast: who is in a smart grid

| Who | What it is | What it sends | What it receives | Power supply |
|---|---|---|---|---|
| **Smart meter** | A meter with a small computer and a modem or radio | Readings, alarms | Some models: commands, for example a remote switch-off | Mains for electricity meters; battery for gas and water meters |
| **DER controller** | A small computer that manages rooftop solar and/or a home battery (DER = Distributed Energy Resource) | Its state, alarms | Commands, set-points, demand-response events | Mains |
| **EV charger** | Charges electric cars | Its state | Commands (charge slower or faster) | Mains |
| **Gateway** (also called a **data concentrator**) | A Linux box that collects data from many small meters | Their readings and alarms, under its own name | Commands meant for them | Mains |
| **Broker** | The MQTT "post office" (ours is Mosquitto) | Passes messages on | Every message | A server run by the utility |
| **Utility control centre** | The utility's servers: the **head-end** that talks to devices, billing, grid control | Commands, GRANTs, demand-response events, receipts | Everything devices send | Servers |
| **Offline policy signer** | A computer that never touches a network | The signed policy (by hand) | Nothing | Kept offline |

DER controllers and EV chargers that speak other grid protocols (IEEE 2030.5 or OCPP) instead of MQTT also join
through a gateway (design document §4.2).

**In our testbed** there is one smart meter, `meter-0001`, and one DER controller, `der-0001`. They are emulated:
programs that behave like these devices.

---

## 2.3 How big are their computers? Device classes C0 to C4

Grid devices range from a chip smaller than a calculator's to a small Linux computer. The design sorts them into
**device classes**, following the IoT standard **RFC 7228** where it applies (design document §5). The part numbers
are real chips [LIT], used only as examples.

| Class | Example chips | RAM | Flash (storage) | Processor | Own network | Can it run our design? |
|---|---|---|---|---|---|---|
| **C0/C1** | ATmega4808 (6 KB RAM), MSP430F6765A (16 KB RAM) | 6–16 KB | 48–128 KB | 8- or 16-bit, up to 25 MHz | Usually none: power line or radio to a gateway | **No.** It sits behind a gateway |
| **C2** | A small Cortex-M0+/M4 with an NB-IoT or LTE-M modem | about 50–128 KB | 256–512 KB, often plus an external flash chip | 32-bit, 48–120 MHz, often no crypto hardware | NB-IoT / LTE-M | **Yes**, with the CONSTRAINED profile |
| **C3** | nRF9160 (256 KB RAM), SAM4CM (up to 304 KB RAM) | 256–304 KB | 1–2 MB | Cortex-M33 or dual Cortex-M4, 64–120 MHz, with AES and SHA-256 hardware | NB-IoT / LTE-M | **Yes**, with the FULL profile |
| **C4** | Linux gateways, DER and EV controllers, data concentrators | 256 MB or more | GBs | Cortex-A, 1 GHz or more | LTE / Ethernet | **Yes**, FULL. Also acts as the gateway for C0/C1 meters |

### What these sizes mean: RAM and flash

A device's chip has two kinds of memory:

- **RAM** is the chip's **desk**: the space where it keeps whatever it is working on *right now*. It is fast and
  small, and it is wiped when the power goes.
- **Flash** is the chip's **cupboard**: where its programs and saved data (keys, the installed policy) stay, even
  without power.

A C0 meter has a 6 KB desk. 6 KB is 6,144 bytes, about two pages of plain text. Put next to it the things our design
has to handle:

| Thing | Size | Compared with a C0 meter's 6 KB of RAM |
|---|---|---|
| A meter reading | 64 B | 1% of it |
| One ML-KEM-768 public key | 1,184 B | A fifth of it |
| One ML-DSA-65 signature (on every command) | 3,309 B | More than half of it |
| The end-to-end handshake (all four messages) | 4,998 B | Over 80% of it |
| The signed policy | 12,194 B | Twice the whole RAM |
| The RAM our security code needs **at once**, at its busiest moment (connecting), even in the light CONSTRAINED profile | 16.7 KB | Almost three times the whole RAM, before the meter does its own job |

The sizes are measured [DOCKER], except the last row [ANALYTICAL, design document §22.2]. A device does not hold all
of these at the same time; the last row is what it needs at the same time.

### Why is the signed policy 12 KB?

The policy is the rulebook from Chapter 1. Four rules sound tiny, and the rules **are** tiny. Almost all of the size
is three post-quantum objects: one signature and two public keys.

| Part | Bytes | Share | What it is | Why it is in the policy |
|---|---|---|---|---|
| **SLH-DSA-SHA2-128s signature** | 7,856 | 64% | The offline signer's signature over everything below | Proves the rulebook is genuine and unchanged |
| **Utility's command public key** (ML-DSA-65) | 1,952 | 16% | The key devices use to check command signatures | Tells every device which key real commands are signed with |
| **Utility's handshake public key** (X25519 + ML-KEM-768) | 1,216 | 10% | The key a device encrypts to in the end-to-end handshake | Tells every device how to recognise the real utility |
| Settings for the three policy classes | 556 | 5% | 21 settings for each class (see "The policy classes in our build" below) | Every device of a class gets the same signed settings |
| The trusted certificate authority (CA) | 411 | 3% | One ECDSA P-256 CA certificate (about 400 B) | Tells devices which TLS certificates to trust |
| The four rules | 123 | 1% | `grid/+/+/telemetry → TELEMETRY`, and so on | Which topic gets which tier |
| Name, version, start time, default tier, a format tag, and the 4-byte length fields | 80 | 1% | `nitk-grid`, version 2, CONTROL as the default, ... | Identify the policy; fix the tier for topics no rule matches |
| **Total** | **12,194** | | | |

The total is measured: the version-2 policy of the live run, scenario S8 [DOCKER]. The split is worked out from the
policy's format in the code ([pqgrid/policy/codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/codec.py>) and
[pqgrid/policy/signed.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/signed.py>)) [ANALYTICAL]. The CA certificate's size is what remains after
the other parts, and every part adds up exactly to the measured total.

So **the signature and the two public keys are 90% of the policy (11,024 B). The rulebook itself, its rules and
settings, is under 800 B.** With classical algorithms (an ECDSA signature, an ECDSA public key and an X25519 key) the
same policy would be about 1.3 KB, about nine times smaller [ANALYTICAL].

**Why is an SLH-DSA signature so big?** It is built only from hash values, many of them, because hashes are all it
relies on (Chapter 6). That size is the price of the most conservative signature there is. We pay it only for the
policy, which is signed rarely and sent rarely (Chapter 1, §1.9).

### Why C0/C1 meters cannot run our design

They hit four separate walls. Any one of them would be enough:

1. **They cannot reach the broker.** Most C0/C1 meters have no modem at all. They talk only to a nearby gateway, over
   the power line or a short-range radio. Without an internet connection there is nothing to run TLS or MQTT over.
2. **Their desk (RAM) is too small.** When connecting (TLS buffers plus the end-to-end handshake), our security code
   needs at least 16.7 KB of RAM at once, even in the light profile [ANALYTICAL, §22.2]. A C0 has 6 KB, a C1 about
   10–16 KB, and the meter also needs RAM for its real job, measuring electricity. TLS 1.3 in OpenSSL alone needs at
   least 16 KB of **stack** (the part of RAM a program uses for its working notes) [LIT Kim & Seo].
3. **Their cupboard (flash) is too small.** The post-quantum code alone is about 38–43 KB: ML-KEM-768 13.3 KB,
   ML-DSA-65 19.3–24.1 KB and SLH-DSA verification 5.3 KB [LIT pqm4, §22.3]. With the hash functions it is about
   40–45 KB. The TLS library, the MQTT client and the meter's own program come on top. A C0/C1 has 48–128 KB in all.
4. **Their processor is too slow.** It is an 8- or 16-bit chip at up to 25 MHz. Even classical X25519 takes 13.9
   million cycles on an 8-bit AVR chip [LIT Düll 2015]: over half a second at 25 MHz. A KEM-MQTT handshake with the
   smaller Kyber-512 took 31.8 million cycles on AVR [LIT Kim & Seo]: over 1.2 s at 25 MHz [ANALYTICAL]. Our
   handshake needs several ML-KEM-768 and X25519 operations.

So the small meters stay simple: they measure, and they report to the gateway. The gateway, a C4 Linux box with plenty
of RAM, flash and speed, runs the heavy security for all of them (§2.4).

**How long the maths takes on a C2**, the smallest class that does run our design: a cold start (TLS plus our
end-to-end handshake) needs about 19.7 million cycles. That is about 0.31 s on a 64 MHz Cortex-M4, and about 1.05 s on
a 125 MHz Cortex-M0+. Both are lower bounds [ANALYTICAL from LIT, §5]. Compare this with the radio: on NB-IoT, a single
round trip can take up to about 10 s [LIT 3GPP primer]. **On these links the computation is not the slow part.
Waiting for the radio is.**

### Two meanings of the word "class"

In this project the word "class" is used for two different things. They are easy to mix up, so here is the
difference.

Think of vehicles:

- The **hardware class** is like the **size** of a vehicle: bicycle, car, lorry. It says what the vehicle *can* do.
- The **policy class** is like the **job** a vehicle does, with its rules: "school bus: at most 40 km/h, only these
  roads". It says what the vehicle *must* do. Our rules are written in the signed policy.

| | Hardware class | Policy class |
|---|---|---|
| Examples | C0, C1, C2, C3, C4 | `smart_meter`, `der_ctrl`, `c2_meter` |
| Answers the question | "How big is this chip?" | "Which settings must this kind of device use?" |
| Who decides it | The chip maker | The utility, when it writes the policy |
| Where it is written | Only in the design document (§5). The code never uses it | In the signed policy. The utility's **registry** records each device's policy class |
| Used by the code? | No | Yes. Every device, the utility and the broker look up a device's settings by its policy class |

The utility chooses policy classes to fit the hardware. A small C2 meter gets a CONSTRAINED class with small limits;
a C4 DER controller gets a FULL class.

How a policy class is used, step by step:

1. When a device is installed, the utility writes it into its registry with its policy class, for example
   `meter-0001 → smart_meter`.
2. The signed policy has an entry called `smart_meter` holding that class's settings.
3. The device uses exactly those settings: which cipher, how big a packet it accepts, whether it accepts commands, how
   it reconnects.
4. The utility and the broker read the same entry, so all three agree, and nobody negotiates anything.

### The policy classes in our build

Our policy defines three policy classes. The live demo and the automated tests both use this same policy. It is built
in one place, `DEFAULT_CLASSES` in [tests/conftest.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/conftest.py>).

| Policy class | Plays the part of | Profile | Cipher for its messages | Takes commands? | Largest MQTT packet it accepts | How it reconnects |
|---|---|---|---|---|---|---|
| `smart_meter` | A meter with its own modem | FULL | AES-256-GCM | No: it only sends TELEMETRY and ALERT | 65,536 B | PERSISTENT (stays connected) |
| `der_ctrl` | A DER controller | FULL | ChaCha20-Poly1305 | CMD, GRANT and SETPOINT, at most 12 set-points a minute | 65,536 B | PERSISTENT |
| `c2_meter` | A small C2 meter | CONSTRAINED | ChaCha20-Poly1305 | No | 4,096 B | BATCH: wakes every 6 hours |

The live scenarios use `meter-0001` as a `smart_meter` and `der-0001` as a `der_ctrl`. `c2_meter` is used in the
automated tests. The three were chosen so that both ciphers and both profiles get tested; they are examples.

Each class has 21 settings ([pqgrid/policy/model.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/model.py>), `ClassProfile`). The main ones, in
plain words:

| Setting | What it means | In our classes |
|---|---|---|
| `profile` | The FULL design, or the lighter CONSTRAINED version for small chips | `c2_meter` is CONSTRAINED |
| `aead` | Which cipher seals the device's end-to-end messages | AES-256-GCM or ChaCha20-Poly1305 |
| `unicast_control`, `cmd_types` | Whether the device accepts commands, and which kinds | `der_ctrl`: CMD, GRANT, SETPOINT. The meters accept none |
| `max_setpoint_rate` | At most how many set-points a minute | 12 for `der_ctrl` |
| `max_packet` | The largest MQTT packet the device can receive | 65,536 B; 4,096 B for `c2_meter` |
| `reconnect`, `reconnect_interval_s` | BATCH or PERSISTENT (§2.10), and how often a BATCH device wakes | `c2_meter`: BATCH, every 21,600 s (6 hours) |
| `keepalive_s` | How often a connected device that has nothing to send says "still here" | 300 s |
| `max_chain_age_s` | The longest an end-to-end session may last before a new full handshake | 604,800 s (7 days) |

**Why ChaCha20-Poly1305 for some classes?** A chip without AES hardware runs AES slowly in software, and the usual
software versions leak timing information. ChaCha20 is fast and safe in plain software. Chips with AES hardware use
AES-256-GCM (design document §7.8, §7.9).

**Why the settings live in the signed policy, and are never negotiated.** Suppose a device could announce "I am a
small device, give me the light settings". Then an attacker in the middle could announce it on the device's behalf
and get every device onto the weakest settings. So each class's settings are fixed in the signed rulebook, and nobody
can talk a device out of them (design document §5). This is the same "no downgrade" idea as in Chapter 1.

---

## 2.4 Gateways, and the path a message really takes

This answers the question you asked after Chapter 1: **does a meter talk to the broker directly?**

### Meters with their own modem (C2, C3)

Yes: **one TLS connection** runs from the meter to the broker. Physically, that connection passes through many
machines, but none of them can read it:

```
 meter's modem ──radio──► cell tower ──► operator's network ──► internet ──► broker
 └──────────────────────── one TLS connection (one "hop") ────────────────────────┘
    the tower and the routers carry the bytes, but cannot read them, and any change is detected
```

So one TLS **hop** covers many physical links. A network attacker could sit on any of them and record the traffic.
That is why the TLS key exchange must already be post-quantum (Chapter 8).

### Tiny meters (C0/C1): through a gateway

They have no internet connection of their own. They talk to a nearby **gateway** (a C4 box, often on a pole or in a
substation) over the power line itself (**PLC**, power-line communication) or a short-range radio, using the meter
standard **DLMS/COSEM**. The gateway does the MQTT, the TLS and our end-to-end session for them:

```
 ┌─────────┐
 │ meter A ├──┐
 └─────────┘  │
 ┌─────────┐  │  DLMS/COSEM over     ┌──────────┐  hybrid TLS  ┌────────┐  hybrid TLS  ┌─────────┐
 │ meter B ├──┼─ power line or ─────►│ gateway  │◄════════════►│ broker │◄════════════►│ utility │
 └─────────┘  │  radio               │   (C4)   │              └────────┘              └─────────┘
 ┌─────────┐  │                      └────┬─────┘                                          ▲
 │ meter C ├──┘                           └═══════ end-to-end post-quantum session ════════┘
 └─────────┘
 └ classical security: not our part ┘└──────────────── post-quantum: our design ─────────────────┘
```

**The honest boundary** (say this clearly in the viva). For C0/C1 meters, our post-quantum end-to-end protection
covers **gateway ↔ utility only**. The meter ↔ gateway link uses DLMS/COSEM's own security (AES-GCM and ECDSA), which
is classical and outside our scope (design document §2.4, §4.2).

**How the broker sees a gateway:**

- The gateway publishes under **its own** device ID.
- The message content says which meter a reading belongs to.
- The broker's access list lets the gateway use only its own topics.

---

## 2.5 The networks: slow, sleepy and expensive

Grid devices do not sit on fast office Wi-Fi. They use **NB-IoT** or **LTE-M** (cellular networks made for small
devices), power-line links, or radio meshes. Gateways use LTE or Ethernet. Here are the facts that shaped our design
(design document §2.3), in plain words:

| Fact | Value | What it forces in our design |
|---|---|---|
| **Slow links** | NB-IoT: tens of kbit/s; a round trip can take up to about 10 s [LIT 3GPP primer] | Count bytes and round trips. At 20 kbit/s, one 3,309 B signature alone takes about 1.3 s to send [ANALYTICAL] |
| **The radio eats the battery** | One small NB-IoT exchange costs about 280 mAs, measured on a live network [LIT Lukic 2020]. Per reconnect, the radio costs at least 20–25 times the cryptography [ANALYTICAL, §22.9] | Wake up less often. Faster algorithms barely change the energy |
| **Small packet limits** | A device may declare a maximum MQTT packet of 4–16 KiB | Every message must fit its class's limit. The broker silently drops anything larger, and the device never finds out [DOCKER T1] |
| **No reliable clock** | Many devices have no battery-backed clock; the time resets after a power cut | The design must never need a correct clock to connect (Chapter 8) |
| **Long life** | 15–20 years on the wall | Must be post-quantum **today** (Chapter 6) |
| **Mains or battery** | Electricity meters, DER and chargers are on mains; gas and water meters run on batteries | Energy matters most for battery meters |

Remember the second row. It surprises most people: **for a battery meter, post-quantum cryptography costs mainly
bytes and radio time, not processor energy.**

---

## 2.6 The messages: what, how often, which tier

Here is every kind of message in Objective 1. The examples are the ones from our live run
([OBJECTIVE1-REPORT.md §5](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/OBJECTIVE1-REPORT.md>)).

| Message | Direction | Example | How often | Tier |
|---|---|---|---|---|
| **Reading** | device → utility | `kWh=1234.5;V=230.1;A=4.2` (24 B) | Every 15 minutes: 96 a day (design document §2.3) | TELEMETRY |
| **Alarm** | device → utility | `TAMPER: cover opened` (12 B) | Only when something happens | ALERT |
| Alarm receipt (**ACK**) | utility → device | "alarm number 7 received" | One per alarm | Protected end to end by a code (a MAC) |
| **Discrete command** | utility → device | `CURTAIL 50%`, valid for 300 s (11 B) | A few a day: DER control under IEEE 2030.5 polls every 10–15 minutes (§2.3) | CONTROL, signed |
| Command status | device → utility | `OK` | One per command | Protected end to end by a MAC |
| **GRANT** | utility → device | "Power between −5,000 and +5,000 W, at most 12 changes a minute, for 1 hour" | For example hourly | CONTROL, signed |
| **SETPOINT** | utility → device | `2,500 W` | Up to every 5 s, within a GRANT | CONTROL, not signed (the GRANT is) |
| **Zone key** | utility → each zone member | a new key for the zone | When a zone's members change, and weekly | CONTROL |
| **Demand-response event** (a broadcast) | utility → a whole zone | `SHED 20% 14:00-16:00`, valid for 600 s | Occasionally, for example on a hot afternoon | CONTROL, signed |
| **Policy** (the rulebook) | offline signer → everyone | the signed policy, 12,194 B | Rarely; by hand in this build | Signed with SLH-DSA |
| Firmware | utility → devices | a new program for the device | Rarely | Objective 2, next semester |

**Demand response** means the utility asks a whole area to use less (or more) power for a while. On a hot afternoon,
when every air conditioner is running, it can ask a zone to cut its load by 20% for two hours, exactly the event in
our scenario S6.

**Where "a set-point every 5 s" comes from.** It is the "nominal" DER traffic profile of Alghawli et al., the traffic
source our report cites. That profile is itself a simulation [SIMULATED in the source]. Our `der_ctrl` class allows
up to 12 set-points a minute, which is one every 5 s.

---

## 2.7 What an attacker gains from each message

| Message | If an attacker **reads** it | If an attacker **changes or fakes** it | If an attacker **replays** it (sends an old copy again) | How far the harm spreads |
|---|---|---|---|---|
| Reading | Learns when a house is empty, and the family's habits | Wrong bills; hides electricity theft | Double-counted readings | One house |
| Alarm | Learns which meters are being tampered with | Hides theft by blocking the alarm; or sends repair crews to fake alarms | A repeated false alarm | One house |
| Discrete command | Learns what the utility is doing | Switches a house off; cuts a home's solar output | Runs yesterday's command again today | One device per message (many devices with many messages) |
| GRANT / SETPOINT | Little | Drives a battery to full charge or full discharge | Re-applies an old set-point | One device |
| Demand-response event | Learns the utility's plans for grid stress | **One** fake message moves a whole zone at once | Repeats a load cut | A whole zone |
| Policy | Nothing: it is public | Changes every protection above (your question after Chapter 1) | Brings back an old, weaker rulebook | The whole fleet |
| Firmware | Little | Takes over the device for good | Installs an old version with known bugs | The whole fleet |

Now look at the right-hand column and compare it with the tiers:

| How bad is it? | Tier | Why this tier is enough |
|---|---|---|
| One house, low harm | TELEMETRY: hybrid TLS on every hop | Outsiders, even with a future quantum computer, cannot read or change it. The broker can read it, by design: the utility runs the broker and bills from these readings anyway |
| Harmful if the broker hides, reads or fakes it | ALERT: + end-to-end encryption, numbered, acknowledged | The broker sees only sealed bytes |
| Harmful to the grid | CONTROL: + an ML-DSA-65 signature | Nobody without the utility's command key can create one, not even someone who stole a session key |
| The whole fleet | The policy, signed with SLH-DSA by an offline key | The most conservative signature, for the key that can never be replaced |

The further down this table, the stronger the protection, and the rarer the message. That is why the expensive
protection costs little in total.

**Real-world reminders** (outside our report; widely reported, useful for the viva):

- In December 2015, attackers used stolen remote access to open breakers at substations in Ukraine. About 225,000
  customers lost power for several hours. That attack hit control-centre systems, not meters, but it shows that remote
  commands are what attackers go for.
- In 2018, researchers (Soltan, Mittal and Poor, USENIX Security, "BlackIoT") showed in simulation that switching many
  high-power home devices at the same moment could destabilise a grid. That is the "many devices at once" danger from
  §2.1.

---

## 2.8 Byte by byte: what each message costs

### A reading: 64 bytes become a 108-byte MQTT packet

Take a 64-byte reading on the topic `grid/smart_meter/meter-0001/telemetry`. The MQTT packet that carries it
(a **PUBLISH**) is exactly 108 bytes [DOCKER]. The formula is in [pqgrid/mqtt/topics.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/topics.py>),
`publish_size`:

| Bytes | Field | Why it is there |
|---|---|---|
| 1 | Packet type and flags | "This is a PUBLISH, delivered at least once (QoS 1)" |
| 1 | Remaining length | How many bytes follow (106 fits in one byte; above 127 it takes two) |
| 2 | Topic length | How long the topic text is |
| 37 | The topic text | The address; the broker routes on it |
| 2 | Packet number | The broker's receipt (**PUBACK**) refers to this number. Only for QoS 1 |
| 1 | Properties length | MQTT 5 options; 0 means none |
| 64 | **The reading** | The actual content |
| **108** | | |

Notice that **37 of the 44 extra bytes are the topic name.** That is why MQTT 5 offers **topic aliases** (a 2-byte
number instead of the full name after the first time). In the full-project testbed they cut a 64-byte reading's bytes
on the wire by 27% [DOCKER T5].

**On the wire,** TLS wraps the packet in a **record**: a 5-byte header, 1 byte for the content type and a 16-byte
tamper seal, so 22 bytes more [ANALYTICAL, from the TLS 1.3 standard]. Check it against the measurement:

- with QoS 0 there is no packet number, so the PUBLISH is 106 B, and 106 + 22 = **128 B**. That is exactly what the
  full-project testbed measured [DOCKER T5];
- with QoS 1 it measured **157 B**. That is 108 + 22 = 130 B for the reading, plus 27 B for the broker's receipt in
  its own TLS record [DOCKER T5].

Every tier pays this MQTT and TLS wrapping. The "+0 / +73 / +3,402" numbers from Chapter 1 are what each tier adds
**on top**.

### The same 64 bytes, sent as each tier

| 64 B of content sent as | End-to-end envelope | MQTT packet | Added by the tier | Reply |
|---|---|---|---|---|
| TELEMETRY | none: the 64 B as is | 108 B | 0 | Only the broker's PUBACK |
| ALERT | 137 B | 178 B | 73 B | ALERT ACK, 65 B, end to end from the utility |
| CONTROL: command | 3,466 B | 3,504 B | 3,402 B, of which 3,309 B is the signature | Status ACK, 83 B, end to end from the device |
| CONTROL: SETPOINT (within a GRANT) | 97 B | 135 B | — | A combined ACK for many set-points |

All sizes are measured [DOCKER] ([OBJECTIVE1-REPORT.md §6](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/OBJECTIVE1-REPORT.md>)). The same thing as a
picture, MQTT packet sizes with one block per 100 bytes:

```
 TELEMETRY  █                                      108 B
 ALERT      ██                                     178 B
 CONTROL    ███████████████████████████████████  3,504 B
 SETPOINT   █                                      135 B
```

The two breakdowns you already know (Chapters 11 and 12 go through them in full):

- **ALERT +73 B** = message type 1 + session number 8 + message number 8 + alarm ID 16 + tamper seal (AEAD tag) 16 +
  six 4-byte length fields 24. The nonce is worked out from the message number, so it is not sent.
- **CONTROL +3,402 B** = ML-DSA-65 signature 3,309 + outer header 33 + tamper seal 16 + command fields 44 (command
  number, expiry time and so on).

### What this means in radio time

At 20 kbit/s, a typical good NB-IoT speed [ANALYTICAL]:

- a reading (157 B on the wire) takes about **0.06 s**;
- a command (3,504 B plus 22 B of TLS) takes about **1.4 s**, more than 20 times longer.

That is the whole argument of Objective 1 in two lines: sign only what must be signed.

---

## 2.9 Connection cost: what a device pays just to get online

Before a device can send its first protected alarm, it has to connect. This is the **connection cost**, paid once per
connection, not per message.

| Step | What happens | Bytes | Label |
|---|---|---|---|
| 1. TCP | Open the network connection | A few small packets | — |
| 2. TLS 1.3 handshake | Hybrid key exchange (X25519MLKEM768); ECDSA certificates from both sides | 4,695 B | [DOCKER T5] |
| 3. MQTT CONNECT and CONNACK, plus two TLS **session tickets** | Log in to the broker. The tickets allow a cheaper reconnect later | 1,567 B more, so 6,262 B in all | [DOCKER T5] |
| 4. End-to-end handshake | CH 2,493 + SH 2,412 + DF 46 + FIN 47 | 4,998 B | [DOCKER] |
| **Cold start in total** | | **About 11.3 KB**, plus a few hundred bytes of MQTT and TLS wrapping around the four handshake messages | [ANALYTICAL] |

### Why so long? (headlines only; the full breakdowns are in Chapters 8 and 10)

**TLS (4,695 B):**

- The two hybrid key shares make up half of it:
  - device → broker: 1,216 B (an ML-KEM-768 public key of 1,184 B plus an X25519 key of 32 B);
  - broker → device: 1,120 B (an ML-KEM-768 ciphertext of 1,088 B plus an X25519 key of 32 B).
- Each ECDSA certificate is 394–426 B.
- The rest is the hello messages, signatures and Finished messages.
- Classical TLS would be about 2.3 KB smaller [DOCKER T5].

**End-to-end (4,998 B):**

- Four hybrid objects make up 92% of it (4,576 B):
  - in CH: the device's one-time public key (1,216 B) and a ciphertext to the utility's key (1,120 B);
  - in SH: a ciphertext to the one-time key (1,120 B) and a ciphertext to the device's key (1,120 B).
- An X25519-only version would be about 550 B [ANALYTICAL].

So post-quantum protection adds roughly 7 KB to a cold start [ANALYTICAL]: about 2.3 KB in TLS, about 4.4 KB end to end.

### When each part is paid

- **TLS: at every connection.**
  - In the historical two-hour-ticket experiment, an eligible reconnect **resumes** with its TLS credential: 3,613 B (4,438 B with CONNECT and
    new tickets) [DOCKER T5]. A resumed connection still runs the hybrid key exchange, so it is still post-quantum.
  - After that experiment's ticket expires, it needs full TLS. Current eligibility also depends on authorization, context and server policy.
- **End-to-end: only when the device has no session.**
  - That happens at the first start, after a reboot or power cut (the session keys live only in RAM), after a policy
    change, after the utility restarts, and when the session reaches its maximum age (7 days for our classes,
    `max_chain_age_s` in the policy).
  - A network drop alone does **not** need a new end-to-end handshake. The device keeps its session in RAM and
    reconnects with TLS only ([pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>)).

**Careful with one phrase.** The report (Chapter 4) and Chapter 1 say "every reconnection is a full handshake". The
precise version, for the viva: *every time the end-to-end session has to be set up again, it is a full 4,998-byte
handshake, because this build has no resumption. A network drop alone keeps the session.*

---

## 2.10 A day in the life: connection cost against message cost

### A meter: 96 readings a day

The readings themselves cost 96 × 157 B = **15,072 B, about 15 KB a day** [ANALYTICAL from DOCKER T5]. Now add the
connections. The rows differ only in how the meter reconnects:

| How the meter reconnects | Connection bytes a day | Readings a day | Total a day | Share spent connecting |
|---|---|---|---|---|
| Wakes every 15 min, full TLS each time | 96 × 6,262 = 601,152 B | 15,072 B | **about 0.62 MB** | **98%** |
| Wakes every 15 min, TLS resumed (ticket still valid) | 96 × 4,438 = 426,048 B | 15,072 B | **about 0.44 MB** | **97%** |
| BATCH: wakes 4 times a day (every 6 h) and sends 24 readings each time, full TLS (the ticket has expired) | 4 × 6,262 = 25,048 B | 15,072 B | **about 40 KB** | 62% |
| PERSISTENT: stays connected all day | 6,262 B once | 15,072 B | **about 21 KB**, plus about 9 KB of keep-alive messages (Chapter 3, §3.12) | 29% (about half with keep-alive) |

All figures [ANALYTICAL] from the measured sizes. The first two rows match the design document's 0.62 MB and
0.44 MB a day (§22.6). For the BATCH row the design document gives about 0.03 MB, which counts the cheaper resumed TLS.
With 6 hours between wakes the 2-hour ticket has expired, so about 40 KB is the safer figure.

On top of any row, add **4,998 B** each time the end-to-end session must be set up again (first start, reboot or power
cut, policy change, and at least once every 7 days).

**The lesson.** For a meter, **getting online costs far more than all its messages together**: 97–98% of its bytes
if it wakes every 15 minutes. The tiers decide *what* is protected. *How often the device reconnects* decides how many
bytes it spends. That is why:

- the signed policy fixes a reconnect strategy for each class: **BATCH** (wake every few hours, send what has
  collected) or **PERSISTENT** (stay connected where the radio allows);
- Objective 3 (PASR, next semester) makes the end-to-end part of a reconnect cheap.

Staying connected is not free either: it needs keep-alive messages, and on a battery meter it keeps the radio awake.
It suits mains-powered devices such as DER controllers.

### A DER controller: commands and set-points

**At normal rates** (a few commands a day, IEEE 2030.5 style), signing every command costs about 14 KB a day. That is
**fine** [ANALYTICAL, design document §13.3]. A DER controller's whole day is about 0.10 MB, with 21% spent on security
[ANALYTICAL, §22.6].

**At a set-point every 5 s** (17,280 a day), signing every set-point would be too costly:

| | Sign every set-point | One GRANT an hour + SETPOINTs |
|---|---|---|
| Envelopes a day | 17,280 × 3,466 B ≈ 59.9 MB | 24 × 3,477 B + 17,280 × 97 B ≈ 1.76 MB |
| On the wire a day (with MQTT, TLS and ACKs) | about 61 MB | about 3.3 MB |
| Radio airtime a day at 20 kbit/s | **about 7 hours** | **about 35 minutes** |
| Signature checks a day on the device | 17,280 (about 652 s of processor time at 64 MHz) | 24 |

The envelope row is calculated from our measured sizes [ANALYTICAL from DOCKER]. The other rows come from the design
document [ANALYTICAL, §13.3]. Its on-the-wire figures were calculated before the build and rise by about 2% with the
measured sizes; no conclusion changes. Chapter 12 explains how a GRANT keeps SETPOINTs safe without their own
signatures.

---

## 2.11 What these facts force on the design

| Fact from this chapter | Design choice it forces | Chapter |
|---|---|---|
| Messages differ hugely in how much harm they can do | Three tiers, chosen per topic | 9 |
| Every message passes through a broker that might be hacked | End-to-end protection for ALERT and CONTROL | 8, 10 |
| Commands can destabilise the grid, above all broadcast ones | Signatures on commands, GRANTs and demand-response events | 12 |
| Devices live 15–20 years, and traffic can be recorded now | Post-quantum key exchange today, on every hop and end to end | 5, 6 |
| Chips range from 6 KB to GBs of RAM | Class profiles in the signed policy; tiny meters behind gateways | 9 |
| Links are slow and radios eat batteries | Count bytes and round trips; a reconnect strategy per class; Objective 3 | 10, 15 |
| Set-points can come every 5 s | GRANT + SETPOINT instead of a signature on each | 12 |
| Packet limits can be 4 KiB | Every message must fit the class's limit | 9, 13 |
| Devices often have no reliable clock | Connecting never needs a correct clock | 8 |

---

## 2.12 New words in this chapter

| Word | Meaning |
|---|---|
| Substation | Where high-voltage power is stepped down for local streets |
| Grid frequency | The rhythm of the alternating current (50 Hz in India); it drifts when supply and use differ |
| Head-end | The utility's system that talks to the devices in the field |
| DER controller | Small computer managing rooftop solar and/or a home battery |
| EV charger | Charging point for electric vehicles |
| Gateway / data concentrator | A Linux box that connects many small meters to the network |
| RAM | The chip's working memory (its "desk"): fast, small, wiped when the power goes |
| Flash | The chip's long-term storage (its "cupboard"): programs and saved data, kept without power |
| Stack | The part of RAM a program uses for its working notes while it runs |
| Certificate authority (CA) | The organisation (here, the utility's own) whose certificates prove who a TLS server or device is |
| Device class (C0–C4) | Size of a device's chip, from tiny (C0) to Linux-class (C4), based on RFC 7228 |
| Policy class | A named set of settings in the signed policy (`smart_meter`, `der_ctrl`, `c2_meter`) |
| Profile (FULL / CONSTRAINED) | The full design, or a lighter version for small chips |
| Registry | The utility's list of devices: class, public key, active or revoked |
| PLC | Power-line communication: data sent over the electricity wires themselves |
| DLMS/COSEM | The standard protocol between meters and gateways |
| NB-IoT / LTE-M | Cellular networks made for small, low-power devices |
| Round trip | A message there and its answer back |
| mAs (milliamp-second) | A unit of battery charge used |
| Maximum packet size | The largest MQTT packet a device accepts; the broker silently drops bigger ones |
| PUBLISH / PUBACK | An MQTT message / the broker's receipt for it |
| QoS 0 / QoS 1 | Send once without a receipt / repeat until a receipt arrives |
| Topic alias | A short number used instead of the full topic name |
| TLS record | One wrapped chunk of TLS data: 5-byte header + content-type byte + 16-byte tamper seal |
| Connection cost | Bytes and time spent getting online, paid once per connection |
| Per-message cost | Bytes each message adds |
| TLS session ticket | Broker credential for a cheaper reconnect; the old experiment observed a two-hour lifetime |
| BATCH / PERSISTENT | Wake every few hours and send everything / stay connected |
| Demand response (DR) | The utility asking a whole area to change its power use for a while |
| Zone key | A key shared by the members of a demand-response zone |
| Blast radius | How far the harm from one forged message spreads |

---

## 2.13 Check yourself

Try to answer each one out loud before you read the answers below.

1. Why is "many devices changing at once" more dangerous than one device going wrong?
2. What is a C0/C1 device, and why can't it run our design? How is its data protected, and where does our
   post-quantum protection stop?
3. What is the difference between a hardware class and a policy class?
4. Why are a class's settings fixed in the signed policy instead of being agreed when the device connects?
5. A meter connects to the broker through a cell tower and the operator's routers. Can they read its traffic?
6. A 64-byte reading becomes a 108-byte MQTT packet. Where do the 44 extra bytes go, and how can they be reduced?
7. Why does an alarm add only 73 bytes, but a command 3,402?
8. How long does a command take to send at 20 kbit/s, compared with a reading? What does that tell you?
9. What does a meter pay to get online for the first time, and why is it so large?
10. If the mobile network drops for a minute, does the meter repeat the 4,998-byte end-to-end handshake?
11. A meter wakes every 15 minutes. What share of its bytes goes on connecting, and what are the fixes?
12. Why does a DER controller with a set-point every 5 s use GRANT + SETPOINT instead of signing each set-point?
13. Which message has the largest blast radius, and how is it protected?
14. For a battery gas meter, does a faster post-quantum algorithm save much battery?
15. The signed policy is 12,194 B, but it has only four rules. What takes up the space?

### Answers

1. The grid must balance supply and use every second. One wrong device is a small change; thousands changing at once
   shift the balance, the frequency drifts, and protection equipment cuts off whole areas.
2. A tiny meter chip with 6–16 KB of RAM. TLS 1.3 alone needs at least 16 KB of stack, and our security path needs
   at least 16.7 KB of RAM. So it talks to a C4 gateway over DLMS/COSEM, and the gateway runs TLS and the end-to-end
   session for it. Our post-quantum protection covers gateway ↔ utility only; the meter ↔ gateway link is classical
   and outside our scope.
3. A hardware class (C0–C4) says how big the chip is. A policy class (`smart_meter`, `der_ctrl`, `c2_meter`) is a
   named set of settings in the signed policy: profile, cipher, allowed commands, packet limit, reconnect strategy.
4. If settings were agreed on the wire, an attacker in the middle could ask for the weakest ones on a device's behalf
   (a downgrade). Fixed in the signed policy, nobody can change them without breaking the signature.
5. No. One TLS connection runs from the meter to the broker. The tower and routers carry encrypted bytes they cannot
   read, and any change they make is detected. Because they could record the bytes, the TLS key exchange is
   post-quantum.
6. 1 byte packet type, 1 byte length, 2 bytes topic length, 37 bytes topic, 2 bytes packet number, 1 byte properties
   length. Most of it is the topic name, so MQTT 5 topic aliases (a short number instead of the name) cut the bytes
   on the wire by 27% [DOCKER T5].
7. An alarm needs only symmetric protection: a few header fields and a 16-byte tamper seal, because its keys were
   agreed once in the handshake. A command also carries a 3,309-byte ML-DSA-65 signature on every message.
8. About 1.4 s for a command against about 0.06 s for a reading, at 20 kbit/s [ANALYTICAL]. Signatures are expensive
   on these links, so we sign only commands.
9. About 11.3 KB: 6,262 B for TLS with the MQTT login and session tickets, plus 4,998 B for the end-to-end handshake.
   It is large because of the hybrid post-quantum key shares: 2,336 B in TLS and 4,576 B (92%) in the end-to-end
   handshake.
10. No. The end-to-end session stays in RAM; the meter reconnects with TLS only (resumed if its credential remains eligible). The
    end-to-end handshake repeats only after a reboot or power cut, a policy change, a utility restart, or when the
    session reaches its 7-day maximum age.
11. 97–98% (about 0.44–0.62 MB a day against 15 KB of readings) [ANALYTICAL]. The fixes: BATCH (wake only a few
    times a day), PERSISTENT (stay connected), TLS resumption, and Objective 3 for cheap end-to-end resumption.
12. 17,280 signed set-points a day would mean about 61 MB and about 7 hours of radio time a day. One signed GRANT an
    hour plus 97-byte SETPOINTs needs about 3.3 MB and 35 minutes, with 24 signature checks instead of 17,280.
13. The policy (and, next semester, firmware): one forged copy would affect the whole fleet. It is signed with
    SLH-DSA by an offline key. Among everyday messages, the demand-response broadcast reaches a whole zone, so it
    carries an ML-DSA-65 signature.
14. Hardly. Per reconnect the radio costs at least 20–25 times the cryptography. Waking up less often saves far more.
15. Three post-quantum objects: the SLH-DSA signature (7,856 B), the utility's ML-DSA-65 command key (1,952 B) and
    its hybrid handshake key (1,216 B). Together they are 90% of it. The rules and class settings are under 800 B.

---

**Next: [Chapter 3, MQTT from zero](Chapter-03-MQTT-From-Zero.md).** Topics, publish and subscribe, QoS levels,
retained messages, sessions, the broker's access list, and where MQTT's security stops.
