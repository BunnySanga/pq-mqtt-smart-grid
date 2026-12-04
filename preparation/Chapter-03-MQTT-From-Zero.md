# Chapter 3: MQTT from Zero

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain how MQTT works, packet by packet:

- what a topic is, and how the wildcards `+` and `#` work;
- what each MQTT packet does, and how many bytes it costs;
- the three delivery levels (QoS 0, 1 and 2), and which ones we use;
- retained messages, sessions, keep-alive and the "last will";
- how the broker decides who may publish or read a topic (its **access list**);
- where MQTT's own security stops, and why that leaves room for our design.

**Reading time:** about 45 minutes. Some byte counting, no maths. New words are in **bold** the first time and
collected in the word list at the end.

**Where the facts come from:**

- the MQTT 5.0 standard (OASIS, 2019), cited in the report as [mqtt5];
- the design document, BalaMP-Master.md: §10 (MQTT and broker security), §27.1 (broker configuration);
- the code of our build: [pqgrid/mqtt/topics.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/topics.py>),
  [pqgrid/mqtt/broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>),
  [pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) and
  [pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>).

Packet sizes marked [ANALYTICAL] are worked out from the MQTT 5 packet formats; the ones marked [DOCKER] were measured.

---

## 3.1 What MQTT is

**MQTT** is a messaging protocol: a set of rules for how small devices send messages to each other. It was made in
1999 for oil pipelines with slow, expensive satellite links, so it was built to use few bytes. Today it is an open
standard (version 5.0, from 2019) and one of the most used protocols for IoT devices.

Three ideas make MQTT what it is:

1. **A broker in the middle.** Devices never send to each other directly. Every message goes to the broker, which
   passes it on. Our broker is **Mosquitto**, a free MQTT broker.
2. **Publish/subscribe.** A sender **publishes** a message to a **topic** (a name, like an address). Anyone who has
   **subscribed** to that topic gets a copy. The sender does not know, or care, who receives it.
3. **One long-lived connection.** Each device opens one **TCP** connection to the broker (TCP is the internet's
   standard "reliable pipe": bytes arrive complete and in order) and keeps using it for everything it sends and
   receives.

**The post-office picture from Chapter 1, made more exact:**

| Post office | MQTT |
|---|---|
| The post office | The broker |
| The address written on the envelope | The topic |
| Posting a letter | Publishing |
| Renting a post-office box for an address | Subscribing |
| A registered letter with a receipt | QoS 1 |
| A note left at the counter: "if I stop coming, tell my family" | The last will |
| A list of who may use which box | The broker's access list (ACL) |

**Why the grid uses it:** devices only need to know one address (the broker); a device that is asleep or offline
can collect its messages later; and the bytes on top of each message are few. That last point is easy to check, and
we do it in §3.4.

---

## 3.2 Topics and wildcards

### Topic names

A topic is a text string made of **levels** separated by `/`. Our topics follow one pattern:

```
grid / smart_meter / meter-0001 / telemetry
 │         │            │            │
 │      policy class  device ID    kind of message
 root
```

Here is every topic our build uses ([topics.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/topics.py>), design document §10.1):

| Topic | Published by | Read by | What travels on it |
|---|---|---|---|
| `grid/{class}/{id}/telemetry` | the device | the utility | Readings (TELEMETRY tier) |
| `grid/{class}/{id}/alert` | the device | the utility | ALERTs; command status ACKs; zone-key requests |
| `grid/{class}/{id}/control` | the utility | the device | Commands, GRANTs, SETPOINTs, zone keys; ALERT ACKs; re-sent demand-response events |
| `grid/{class}/{id}/status` | the device (or the broker, for its last will) | the utility | `online` / `offline` |
| `pqgrid/hs/{id}/up` | the device | the utility | Handshake messages CH and DF (Chapter 10) |
| `pqgrid/hs/{id}/down` | the utility | the device | Handshake messages SH and FIN; the "resync hint" |
| `grid/dr/{zone}/{group}/event` | the utility | the zone's members | Demand-response events (Chapter 12) |

Notice one design rule: **no reply gets a topic of its own.** An ACK always travels on a topic whose publisher and
direction already fit. For example, the utility's ACK for an alert goes back on the device's `control` topic, which
the utility may already write and the device may already read. So adding ACKs gave nobody any new right on the broker.

**Device IDs are restricted** to lowercase letters, digits and `-`, at most 32 characters
(`^[a-z0-9][a-z0-9-]{0,31}$`, [registry.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/registry.py>)). The reason: a device ID becomes a
topic level and a name in the broker's access list. If a device could be called `+` or `#` or `a/b`, its name would
turn into a wildcard or an extra level, and it could gain rights over other devices' topics. This is called an
**injection** attack, and the restriction blocks it (tested).

### Wildcards

When you **subscribe**, you may use a **topic filter** with wildcards instead of one exact topic:

| Wildcard | Meaning | Example filter | Matches | Does not match |
|---|---|---|---|---|
| `+` | exactly one level, anything in it | `grid/+/+/alert` | `grid/smart_meter/meter-0001/alert` | `grid/smart_meter/meter-0001/telemetry`; `grid/dr/f7/x/alert` (5 levels) |
| `#` | any number of levels, only at the end | `grid/#` | every topic that starts with `grid/` | `pqgrid/hs/meter-0001/up` |

Wildcards are allowed only in filters (when subscribing, and in our policy's rules), never in the name of a topic you
publish to. The utility subscribes with four filters: `pqgrid/hs/+/up`, `grid/+/+/alert`, `grid/+/+/telemetry` and
`grid/+/+/status`.

The same `+` and `#` appear in our signed policy's rules (Chapter 9): `grid/+/+/alert → ALERT` means "every
device's alert topic is in the ALERT tier". The matching code is in
[pqgrid/policy/engine.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/engine.py>), `topic_matches`.

---

## 3.3 The packets of MQTT

Everything in MQTT is a **packet**: a short block of bytes with a known layout. These are the ones our build uses:

| Packet | Direction | What it says | Post-office picture |
|---|---|---|---|
| **CONNECT** | client → broker | "Hello, I am meter-0001; keep my session; my largest packet is 65,536 B; my last will is …" | Signing in at the counter |
| **CONNACK** | broker → client | "Accepted" (or a reason why not), and whether it still has your session | "Welcome back, we kept your box" |
| **PUBLISH** | either way | "Here is a message for topic T" | A letter |
| **PUBACK** | receiver → sender | "I got your PUBLISH number N" (QoS 1 only) | The receipt for a registered letter |
| **SUBSCRIBE** | client → broker | "Send me everything on these topics" | Renting a box |
| **SUBACK** | broker → client | "Granted" or "refused", for each topic | The rental receipt |
| **UNSUBSCRIBE / UNSUBACK** | client ↔ broker | "Stop sending me this topic" | Giving the box back |
| **PINGREQ / PINGRESP** | client ↔ broker | "Still here?" / "Yes" | A wave to the clerk |
| **DISCONNECT** | either way | "I am leaving now" (a clean goodbye) | Signing out |

### The fixed header: the first 2–5 bytes of every packet

Every packet starts the same way:

```
 byte 1:            [ packet type : 4 bits ][ flags : 4 bits ]
 bytes 2 to 5:      remaining length (1 to 4 bytes)
```

- **Packet type**: CONNECT is 1, PUBLISH is 3, PUBACK is 4, SUBSCRIBE is 8, PINGREQ is 12, and so on.
- **Flags**: for PUBLISH they hold the QoS level (2 bits), a DUP bit ("this is a resend") and a RETAIN bit (§3.6).
- **Remaining length**: how many bytes follow. It uses 7 bits per byte; the eighth bit says "another length byte
  follows". So a length below 128 takes 1 byte, below 16,384 takes 2 bytes, below about 2 million takes 3 bytes, and
  the maximum (about 268 MB) takes 4 bytes. This is why small messages pay only 2 bytes of fixed header.

---

## 3.4 Byte by byte: what each packet costs

### PUBLISH: a 64-byte reading becomes 108 bytes

You saw this in Chapter 2, §2.8. Here it is once more, now with each field's MQTT name:

| Bytes | Field | Why it is there |
|---|---|---|
| 1 | Fixed header: type 3 (PUBLISH), QoS 1, DUP 0, RETAIN 0 | Says what kind of packet this is |
| 1 | Remaining length = 106 | Below 128, so one byte |
| 2 | Topic length = 37 | MQTT strings carry their length first |
| 37 | `grid/smart_meter/meter-0001/telemetry` | The address the broker routes on |
| 2 | **Packet identifier** | The number the PUBACK will refer to. Only for QoS 1 and 2 |
| 1 | Properties length = 0 | MQTT 5 options (none here) |
| 64 | The reading | The actual content |
| **108** | | [DOCKER], and exactly the formula `publish_size` in [topics.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/topics.py>) |

With **QoS 0** there is no packet identifier, so the same reading is **106 B**.

The 44 bytes of wrapping are **fixed**: they do not depend on the content. 37 of them are the topic name. That is
why MQTT 5 added the **topic alias**: after the first message, the sender can replace the topic with a 2-byte number.
In the full project's testbed this cut a 64-byte reading from 128 B to 94 B on the wire (QoS 0), 27% less
[DOCKER T5]. Our build does not use topic aliases; the design document recommends them for high-rate telemetry (§10.7).

### The other packets

| Packet | Bytes | Breakdown | Label |
|---|---|---|---|
| CONNECT from `meter-0001` | **81 B** | Fixed header 2 + protocol name `MQTT` with its length 6 + version 1 + flags 1 + keep-alive 2 + properties 11 (length 1, Session Expiry 5, Maximum Packet Size 5) + client ID 12 (2 + `meter-0001`) + will properties 1 + will topic 36 (2 + `grid/smart_meter/meter-0001/status`) + will message 9 (2 + `offline`) | [ANALYTICAL] |
| CONNACK | a few dozen bytes | Fixed header 2 + flags 1 + result code 1 + the broker's properties (its own limits) | not measured separately |
| SUBSCRIBE (2 topics) | **71 B** | Fixed header 2 + packet ID 2 + properties 1 + (2 + 25 + 1 option byte) for `pqgrid/hs/meter-0001/down` + (2 + 35 + 1) for `grid/smart_meter/meter-0001/control` | [ANALYTICAL] |
| SUBACK (2 topics) | **7 B** | Fixed header 2 + packet ID 2 + properties 1 + one result code per topic 2 | [ANALYTICAL] |
| PUBACK | **4–5 B** | Fixed header 2 + packet ID 2 (+ a result code, which may be left out when it is "success") | [ANALYTICAL] |
| PINGREQ, PINGRESP | **2 B each** | Fixed header only | [ANALYTICAL] |
| DISCONNECT | 2 B or more | Fixed header, optionally a reason | [ANALYTICAL] |

There is no user name or password in our CONNECT. The broker learns who the device is from its TLS certificate
instead (§3.9), which is safer than a password sent inside the connection.

### On the wire: add TLS

Our MQTT runs inside TLS (Chapter 5). TLS sends data in **records**, and each record adds 22 bytes: a 5-byte record
header, 1 byte for the inner content type and a 16-byte tamper seal (Chapter 4). So:

| What is sent | MQTT bytes | On the wire with TLS |
|---|---|---|
| A 64-byte reading, QoS 0 | 106 | **128 B** [DOCKER T5] |
| A 64-byte reading, QoS 1 | 108 + the broker's PUBACK | **157 B** = 130 + 27 [DOCKER T5] |
| PINGREQ or PINGRESP | 2 | 24 B [ANALYTICAL] |

**What "on the wire" counts here.** These numbers count the bytes TLS sends. Underneath TLS, every IP packet also
carries about 40 bytes of TCP/IP headers. Those are the same for any design, so neither the report nor this guide
counts them.

---

## 3.5 Quality of service: QoS 0, 1 and 2

MQTT lets each PUBLISH choose how hard the network should try to deliver it. This is the **QoS** (quality of service)
level.

| QoS | Promise | Packets | Post-office picture | Cost |
|---|---|---|---|---|
| **0** | At most once: sent once, never repeated; may be lost | PUBLISH | An ordinary letter | Cheapest |
| **1** | At least once: repeated until a PUBACK arrives; may arrive **twice** | PUBLISH → PUBACK | A registered letter with a receipt | +2 B packet ID, +1 PUBACK |
| **2** | Exactly once between two neighbours | PUBLISH → PUBREC → PUBREL → PUBCOMP | Registered post where both sides sign twice | 2 more packets and 1 more round trip |

**A detail that matters:** QoS works **per hop**. When a meter publishes at QoS 1, the promise is between the meter
and the broker. The broker then delivers to the utility under a second, separate promise. No QoS level promises
anything from the meter to the utility as a whole.

**What we use** (design document §10.7):

| Traffic | QoS | Why |
|---|---|---|
| Handshake, ALERT, CONTROL | 1 | Delivery matters. Duplicates are handled by our own end-to-end layer |
| TELEMETRY | 1 (our build); QoS 0 is allowed per class | QoS 0 saves the PUBACK where losing an occasional reading is acceptable: 29 B less on the wire [DOCKER T5] |
| QoS 2 | **Never** | Two extra packets and an extra round trip for every message, and it still cannot give "exactly once" from device to utility through a broker |

**Duplicates are normal with QoS 1, so every receiver in our design must cope with them.** For example:

- a handshake message that arrives twice gets the **identical** reply twice, from a small store of recent replies
  (the "duplicate cache", Chapter 10);
- every alert carries a 16-byte **alert ID**, so the utility recognises a second copy (Chapter 11);
- every command carries a **command number**, and a second copy is answered `DUP` and not carried out again
  (Chapter 12).

**Order.** MQTT keeps messages in order only **within one topic**. Two messages on two different topics can overtake
each other. Our design never depends on order across topics. This is why queued alerts travel **inside** the
handshake's DF message instead of on their own topic (Chapter 10).

---

## 3.6 Retained messages

A PUBLISH with the **RETAIN** flag asks the broker to keep a copy of the last message on that topic, and to hand it
to anyone who subscribes later. It is like a notice pinned on the post-office wall.

**Objective 1 does not use retained messages.** Every PUBLISH in our build has RETAIN = 0.

Why mention them at all? Two reasons:

- In the full project, **Objective 2** (firmware and policy delivery over the network) will use retained messages, so
  that a device that wakes up later still finds the new firmware waiting.
- A broker could serve an **old** retained message on purpose (an old firmware, an old policy). Our threat model
  counts this as a broker attack (Chapter 8). It is one reason why every policy has a version number and a device
  refuses one that is not newer (Chapter 9).

---

## 3.7 Sessions, keep-alive and the last will

### Sessions: the broker remembers you

An MQTT **session** is what the broker remembers about a client: its subscriptions, and the QoS 1 messages still
waiting for it. Two CONNECT settings control it:

- **Clean Start**: `true` means "forget everything about me"; `false` means "keep my session if you still have it".
- **Session Expiry Interval**: how long the broker keeps the session after the client disconnects.

Our devices connect with **Clean Start = false** and the Session Expiry from their policy class: 604,800 s (7 days)
in all three of our classes ([device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `connect`). The utility
uses 86,400 s (1 day). The effect:

- After a wake-up or a network drop, the broker still has the device's subscriptions, so the device sends **no
  SUBSCRIBE** again. That saves a round trip and about 120 bytes on every reconnect [ANALYTICAL: SUBSCRIBE 71 B +
  SUBACK 7 B, plus 22 B of TLS each].
- While a device sleeps, the broker **queues** QoS 1 messages for it (up to 1,000 per client in our configuration),
  for example a command. The device gets them as soon as it reconnects.

The CONNACK tells the device whether the broker still had its session (**session present**). If not (the first
connection, or the session expired), the device subscribes again
([device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `_on_connect`).

**Careful: two different "sessions".** The MQTT session (the broker remembers your subscriptions) has nothing to do
with our **end-to-end session** (the secret keys a device shares with the utility, Chapter 10). They are kept in
different places and end at different times. When this guide says "session" without a word in front, it means the
end-to-end session.

### Keep-alive: proving you are still there

In CONNECT the client promises to send something at least every **keep-alive** seconds (300 s in our classes). If it
has nothing to send, it sends a 2-byte PINGREQ, and the broker answers with a 2-byte PINGRESP. If the broker hears
nothing for one and a half keep-alive periods, it decides the client is gone and closes the connection.

### The last will, and "online"

In CONNECT a client can leave a **last will**: a message the broker publishes for it if the connection breaks
without a clean DISCONNECT. Our devices leave `offline` on their `status` topic. After every CONNACK they also publish
`online` on the same topic.

The utility counts these `online` messages. MQTT allows only **one connection per client ID**: if a second client
connects with the same ID, the broker closes the first. A cloned device would cause exactly this, again and again. So
if one device ID connects 5 times within 10 minutes, the utility raises a **takeover alarm**
([utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>), `TAKEOVER_LIMIT`). The last will alone cannot show
this: Mosquitto 2.0.21 does not publish the will of a client that was pushed out by a second connection [DOCKER].

---

## 3.8 Maximum Packet Size: the silent drop

A small device has a small receive buffer. In MQTT 5, a client can say in its CONNECT: "**never send me a packet
larger than N bytes**". Our devices declare the `max_packet` of their policy class: 65,536 B for `smart_meter` and
`der_ctrl`, 4,096 B for `c2_meter`.

The surprise is what the broker does with a larger packet. The MQTT 5 standard says it must **discard it silently**.
The device stays connected and never learns that something was dropped. This was verified in the full project's
testbed: a 16,405-byte message was never delivered to clients with limits of 8,192 and 16,384 bytes [DOCKER T1].

So the design never sends a device anything larger than its limit:

- the utility checks every PUBLISH against the device's limit before sending it, and refuses a larger one
  ([utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>), `_publish`);
- the handshake's FIN carries one 69-byte ACK per alert that DF carried, so DF carries only as many queued alerts as
  the FIN can acknowledge within the limit ([envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>),
  `df_alert_limit`, Chapter 11);
- the broker itself refuses anything above 300,000 B from anyone (`max_packet_size 300000`), to protect its memory.

This one rule matters a lot for post-quantum cryptography, where single objects are kilobytes long: a command is
3,504 B, so it fits even a 4,096-byte device, but only just.

---

## 3.9 The broker's access list (ACL)

Mosquitto has an **access list** (ACL): a file that says which user may read or write which topics. In our design:

- the broker learns the **user name** from the device's TLS certificate (`use_identity_as_username`): the certificate
  says `CN = meter-0001`, so the user is `meter-0001`. Nobody types a password;
- the ACL file is **generated**, never written by hand. The utility's ACL compiler builds it from the **signed
  policy** and the **device registry** ([broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>), `compile_acl`), writes it
  in one atomic step, and tells Mosquitto to reload it (a `SIGHUP` signal, no restart needed).

Here is the block it writes for `meter-0001` (from `render_acl`):

```
user meter-0001
topic write grid/smart_meter/meter-0001/telemetry
topic write grid/smart_meter/meter-0001/alert
topic write grid/smart_meter/meter-0001/status
topic read  grid/smart_meter/meter-0001/control
topic write pqgrid/hs/meter-0001/up
topic read  pqgrid/hs/meter-0001/down
```

and the utility's block:

```
user utility
topic read  pqgrid/hs/+/up
topic write pqgrid/hs/+/down
topic read  grid/+/+/telemetry
topic read  grid/+/+/alert
topic read  grid/+/+/status
topic write grid/+/+/control
topic write grid/dr/+/+/event
```

A device in a demand-response zone also gets one `topic read grid/dr/{zone}/{group}/event` line per zone. A
**revoked** device gets no block at all, so it has no rights.

What the ACL achieves: **a captured meter can only use its own topics.** It cannot publish fake readings under
another meter's name, and it cannot read another device's commands. This is why the ACL compiler accepts the policy
only with a valid signature (your question after Chapter 1, Chapter 9).

**A trap found in testing.** When a client subscribes to a topic it is not allowed to read, Mosquitto still answers
"granted" in the SUBACK. It simply never delivers anything on that topic. So our tests check that a message is
actually **delivered** (or not), never only the SUBACK (design document §10.1).

---

## 3.10 Where MQTT's security stops

MQTT itself has almost no security:

| Security need | What plain MQTT offers |
|---|---|
| Hide the content from eavesdroppers | Nothing: packets are plain bytes |
| Prove who the client is | A user name and password, sent inside the connection |
| Detect changes | Nothing |
| Limit who may use which topic | The broker's ACL |

So everyone runs MQTT **inside TLS** (the "S" in MQTTS, usually port 8883). TLS adds encryption, tamper detection and
certificates on each **hop** (Chapter 5). But look at what is still missing, even with TLS and a perfect ACL:

```
   meter ══TLS══►  BROKER  ══TLS══►  utility
                     │
          TLS ends here; the broker sees every
          PUBLISH in full, and could change it,
          drop it, delay it or send it twice
```

- The broker **must** read the topic of every PUBLISH to route it, and with TLS it also sees the content.
- The ACL limits what **clients** may do. It does not limit what the **broker** may do: the broker is the one who
  enforces the ACL.
- QoS 1 makes duplicates normal, so a broker that replays an old message looks just like a normal duplicate.

These three facts are the opening for Objective 1. For TELEMETRY we accept that the broker reads it (the utility runs
the broker). For ALERT and CONTROL we add protection that runs **through** the broker: Chapters 8 to 12.

---

## 3.11 Our broker's configuration, line by line

The broker configuration is also generated and checked by code ([broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>),
`render_config` and `validate_config`), so that a careless edit cannot weaken it:

| Setting | Why |
|---|---|
| `allow_anonymous false` | Every client must present a certificate |
| `listener <port>` with `tls_version tlsv1.3` | TLS 1.3 only. A TLS 1.2 listener would quietly fall back to classical key exchange [DOCKER T7] |
| `require_certificate true`, `use_identity_as_username true` | Mutual certificates; the certificate's name becomes the MQTT user name |
| `acl_file …` | The generated access list (§3.9) |
| `persistence true` | Sessions and queued messages survive a broker restart |
| `max_packet_size 300000` | Protects the broker's memory |
| `max_queued_messages 1000` | Bounds the queue kept for each sleeping client |
| `set_tcp_nodelay true` | Sends small packets at once instead of waiting to group them |
| `user mosquitto` | The broker drops root rights after start |
| `OPENSSL_CONF`: `Groups = X25519MLKEM768:SecP256r1MLKEM768`, `MinProtocol = TLSv1.3` | Only hybrid post-quantum key exchange is offered or accepted (Chapter 5) |

The validator refuses a configuration that breaks any of these rules: for example a listener without `tls_version
tlsv1.3`, or `allow_anonymous true`.

---

## 3.12 Connection cost and per-message cost: the MQTT part

Chapter 2 gave the whole picture. Here is the part that MQTT itself adds, so you can see that MQTT is **not** where
the bytes go.

### Connection cost (MQTT only)

| Step | MQTT bytes | When |
|---|---|---|
| CONNECT | 81 B | Every connection |
| CONNACK | a few dozen bytes | Every connection |
| SUBSCRIBE + SUBACK | 71 + 7 = 78 B | Only when the broker has no session for the device (first connection, or session expired) |
| `online` PUBLISH + PUBACK | 47 + 4–5 B | Every connection |
| **Total** | **about 240 B**, or about 160 B with a kept session | [ANALYTICAL] |

Compare: the TLS handshake is 4,695 B and our end-to-end handshake 4,998 B (Chapter 2, §2.9). **MQTT's own share of a
cold start is about 2%.**

### Per-message cost (MQTT and TLS wrapping)

| Message | Content | MQTT wrapping | TLS record | Broker's PUBACK on the wire | Total on the wire |
|---|---|---|---|---|---|
| Reading, QoS 1 | 64 B | 44 B (37 of it the topic) | 22 B | 27 B | **157 B** [DOCKER T5] |
| Reading, QoS 0 | 64 B | 42 B | 22 B | none | **128 B** [DOCKER T5] |
| Reading, QoS 0 with a topic alias | 64 B | about 10 B | 22 B | none | **94 B** [DOCKER T5] |

So a reading pays 64–93 bytes of wrapping, whatever its content. Every tier pays this wrapping; the tiers add their
own bytes on top (Chapters 9, 11, 12).

### Keep-alive: the cost of staying connected

Chapter 2 said a PERSISTENT device pays "small keep-alive messages". Here is the number. A meter that stays connected
and sends a reading every 15 minutes, with a 300 s keep-alive, needs two PINGREQ/PINGRESP pairs in each 15 minutes
(the reading itself counts as the third sign of life):

- 2 pairs × 96 quarter-hours = **192 pairs a day**;
- each pair is 2 × (2 B + 22 B of TLS) = 48 B;
- **about 9.2 KB a day** [ANALYTICAL].

That raises Chapter 2's PERSISTENT meter from about 21 KB to **about 30 KB a day**: still far below the 0.44–0.62 MB
of waking up every 15 minutes with a new connection.

---

## 3.13 MQTT in our code

| What | Where |
|---|---|
| Topic names; the exact PUBLISH size formula; the reconnect delay | [pqgrid/mqtt/topics.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/topics.py>) |
| The device's connection: Clean Start false, Session Expiry, Maximum Packet Size, keep-alive, last will | [device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `DeviceMqtt.__init__` and `connect` |
| What the device does with each incoming topic | [device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `_on_message` |
| The utility: subscriptions, refusing too-large publishes, takeover alarm | [utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>) |
| Broker configuration, its validator, the ACL compiler | [pqgrid/mqtt/broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>) |

The MQTT client library is **Eclipse Paho** (version 2.1.0); the broker is **Eclipse Mosquitto** (version 2.0.21).

---

## 3.14 New words in this chapter

| Word | Meaning |
|---|---|
| MQTT | A lightweight publish/subscribe messaging protocol for small devices (standard version 5.0, 2019) |
| Mosquitto | The free MQTT broker we use |
| Paho | The MQTT client library our devices and utility use |
| TCP | The internet's reliable byte pipe: bytes arrive complete and in order |
| Topic level | One part of a topic between `/` characters |
| Topic filter | A topic pattern with wildcards, used when subscribing (and in our policy rules) |
| `+` / `#` | Wildcards: exactly one level / any number of levels at the end |
| Packet | One MQTT message unit with a fixed layout (CONNECT, PUBLISH, …) |
| Fixed header | The first 2–5 bytes of every packet: type, flags, remaining length |
| Remaining length | How many bytes of the packet follow; 1–4 bytes long |
| Packet identifier | The 2-byte number that ties a PUBLISH to its PUBACK |
| QoS | Quality of service: 0 = at most once, 1 = at least once, 2 = exactly once (per hop) |
| PUBACK | The receipt for a QoS 1 PUBLISH |
| Retained message | A message the broker keeps and gives to later subscribers |
| MQTT session | What the broker remembers about a client: subscriptions and queued messages |
| Clean Start | CONNECT flag: forget (true) or keep (false) the old MQTT session |
| Session Expiry Interval | How long the broker keeps a disconnected client's MQTT session |
| Session present | CONNACK flag: the broker still had your session |
| Keep-alive | The longest a client may stay silent; PINGREQ fills the silence |
| Last will | A message the broker publishes for a client whose connection breaks |
| Takeover | A second connection with the same client ID pushes out the first |
| Maximum Packet Size | The largest packet a client accepts; the broker silently drops larger ones |
| Topic alias | A short number used instead of the topic name after the first message |
| ACL | Access control list: which user may read or write which topics |
| Injection | Smuggling special characters (`+`, `#`, `/`) into a name to gain rights |
| SIGHUP | A signal that tells Mosquitto to reload its files without restarting |

---

## 3.15 Check yourself

Try to answer each one out loud before you read the answers below.

1. What are the three ideas that make MQTT what it is?
2. Does the filter `grid/+/+/alert` match `grid/dr/f7/aes256gcm/event`? Does `grid/#` match it?
3. Why may a device ID not contain `+`, `#` or `/`?
4. Name the fields of a 108-byte PUBLISH carrying a 64-byte reading. Which field is the largest overhead?
5. What is the difference between QoS 0, 1 and 2? Which do we use, and why never QoS 2?
6. "QoS 1 delivers at least once." At least once from where to where?
7. Why does every receiver in our design have to handle duplicates?
8. What does Clean Start = false with a 7-day Session Expiry give a device that wakes up every few hours?
9. What is the difference between the MQTT session and our end-to-end session?
10. What happens if the utility publishes a 5,000-byte message to a `c2_meter` device? How does the design prevent it?
11. How does the broker know a connecting device is `meter-0001`? Where does its ACL come from?
12. A meter subscribes to another meter's control topic and gets SUBACK "granted". Can it read that meter's commands?
13. With TLS and a strict ACL, what can a hacked broker still do?
14. How many bytes a day does keep-alive cost a PERSISTENT meter, and how does that compare with reconnecting every 15
    minutes?
15. Why does our design never rely on two messages on different topics arriving in order?

### Answers

1. A broker in the middle that every message passes through; publish/subscribe by topic; one long-lived TCP connection
   per device.
2. No: `+` matches exactly one level, and that topic has five levels, not four. Yes: `grid/#` matches every topic that
   starts with `grid/`.
3. The device ID becomes a topic level and an ACL user name. `+`, `#` or `/` would turn it into a wildcard or an extra
   level and could give it rights over other devices' topics (injection).
4. Fixed header 1, remaining length 1, topic length 2, topic 37, packet identifier 2, properties length 1, reading 64.
   The topic name, at 37 bytes; topic aliases replace it with a 2-byte number.
5. QoS 0 is sent once and may be lost; QoS 1 is repeated until a PUBACK arrives and may be duplicated; QoS 2 uses four
   packets to deliver exactly once between two neighbours. We use QoS 1 (QoS 0 is allowed for telemetry). QoS 2 costs
   two extra packets and a round trip per message and still cannot give exactly-once from device to utility through
   a broker, so our own end-to-end layer handles duplicates instead.
6. Only from the sender to the broker (one hop). The broker gives a separate promise on the next hop.
7. QoS 1 can deliver a message twice, and a broker can also replay one on purpose. So handshake messages get identical
   replies from a duplicate cache, alerts carry an alert ID and commands carry a command number.
8. The broker keeps its subscriptions and queues its QoS 1 messages (for example commands) while it sleeps. On waking it
   needs no SUBSCRIBE and receives what was queued.
9. The MQTT session is the broker's memory of a client's subscriptions and queued messages. The end-to-end session is
   the set of secret keys shared by the device and the utility, which the broker never sees.
10. The broker would drop it silently, and the device would never know. The utility therefore refuses to publish
    anything larger than the device's declared limit (4,096 B for `c2_meter`), and DF carries only as many alerts as
    the FIN can acknowledge within that limit.
11. From its TLS certificate (`CN = meter-0001`, `use_identity_as_username`). The ACL is generated by the utility from
    the signed policy and the registry, and the broker reloads it with SIGHUP.
12. No. Mosquitto answers "granted" but never delivers messages the ACL forbids. Tests therefore check delivery, not
    the SUBACK.
13. It sees every PUBLISH in full (TLS ends at the broker), and it could change, drop, delay or replay messages. The ACL
    limits clients, not the broker itself. That is the reason for the end-to-end layer.
14. About 9.2 KB a day (192 PINGREQ/PINGRESP pairs at 48 B each), so about 30 KB a day in total. Reconnecting every 15
    minutes costs 0.44–0.62 MB a day.
15. MQTT keeps order only within one topic. So, for example, queued alerts ride inside the handshake's DF message
    instead of being published separately, where they could arrive before the session exists.

---

**Next: [Chapter 4, symmetric cryptography](Chapter-04-Symmetric-Cryptography.md).** Secrecy and integrity, AEAD,
nonces, hashes, MACs, key derivation with HKDF, and sequence numbers: the tools that protect every message after the
handshake.
