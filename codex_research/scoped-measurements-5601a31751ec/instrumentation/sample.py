"""Fixed, serial real-broker measurement cases. All times use Linux CLOCK_MONOTONIC."""
from contextlib import ExitStack
from time import perf_counter_ns, sleep
import random

from recovery_bench import combined
from observe import Fixture, ROLES, rss

CASES = ["queued/A", "queued/B", "queued/C", "queued/D", "live/A", "live/D", "warm/D",
         "loss-tls/D", "loss-e2e/D"]


def one(events, event, role=None, **fields):
    found = [e for e in events if e["event"] == event and (role is None or e["role"] == role)
             and all(e.get(k) == v for k,v in fields.items())]
    if len(found) != 1:
        raise ValueError(f"{event} {role} {fields}: expected one, observed {len(found)}")
    return found[0]


def at(events, event, role=None, **fields):
    return one(events,event,role,**fields)["time_ns"]


def puback(events, role, topic, message=None):
    publishes = [e for e in events if e["role"] == role and e["event"] == "mqtt_publish_handed_off" and e["topic"] == topic]
    if message:
        # The real workload uses QoS 1. Filter by the wire payload size of the DF from this same connection.
        length = one(events,"e2e_publish",role,message=message)["payload_bytes"]
        publishes = [p for p in publishes if p["size"] == length]
    if len(publishes) != 1:
        raise ValueError(f"ambiguous application PUBLISH {topic}")
    ack = one(events,"broker_puback",role,mid=publishes[0]["mid"])
    if ack["reason"] != 0:
        raise ValueError(f"broker PUBACK reason {ack['reason']}")
    return ack["time_ns"]


def settle_wire(f):
    # Drain residual receiver PUBACKs on both relays outside all reported latency boundaries.
    for role in ROLES:
        f.call(role,"flush")
    previous = f.stream_totals()
    for _ in range(12):
        sleep(.004)
        current = f.stream_totals()
        if current == previous:
            return current
        previous = current
    raise RuntimeError("stream counters failed to settle")


def states(f, phase):
    return {r:f.call(r,"meter",phase) for r in ROLES}


def event_list(snaps):
    return sorted((e for s in snaps.values() for e in s["events"]),key=lambda e:e["time_ns"])


def network(a,b,w0,w1,roles_booted=()):
    m = {}
    for role in ROLES:
        for ix,direction in enumerate(("to_broker","from_broker")):
            k = "mqtt_"+direction+"_bytes"
            value = b[role]["state"][k] - (0 if role in roles_booted else a[role]["state"][k])
            stream = w1[role][ix] - w0[role][ix]
            if value < 0 or stream < value:
                raise ValueError(f"byte windows diverge for {role} {direction}: mqtt={value} tls={stream}")
            m[role+"_"+k] = value
            m[role+"_tls_"+direction+"_bytes"] = stream
    return m


def enrich_states(a,b,broker_pid,broker_before):
    m = {}
    for role in ROLES:
        old,new = a[role]["state"],b[role]["state"]
        m[role+"_cpu_ns"] = b[role]["cpu_edge_ns"] - a[role]["cpu_edge_ns"]
        m[role+"_rss_after_bytes"] = new["rss_bytes"]
        m[role+"_rss_change_bytes"] = new["rss_bytes"] - old["rss_bytes"]
    m["broker_cpu_ns"] = combined.process_cpu(broker_pid) - broker_before
    m["broker_rss_after_bytes"] = rss(broker_pid)
    for role,keys in (("device",("programmed","erases","flash_live")),("utility",("fence","db_bytes","wal_bytes","inbox_rows","inbox_payload_bytes"))):
        for key in keys:
            m[role+"_"+key+"_delta"] = b[role]["state"][key]-a[role]["state"][key]
            m[role+"_"+key+"_after"] = b[role]["state"][key]
    return m


def verify_states(snaps, cls):
    d,u = (snaps[r]["state"] for r in ("device","utility"))
    for s in (d,u):
        if not (s["required_ready"] and s["granted_filters"] and s["tls_version"]=="TLSv1.3" and
                s["tls_group"] in ("X25519MLKEM768","SecP256r1MLKEM768")):
            raise RuntimeError("required MQTT subscriptions or hybrid TLS not established")
    if d["policy_digest"]!=u["policy_digest"] or not d["confirmed"] or d["session_label"]!=u["session_label"]:
        raise RuntimeError(f"unconfirmed session or policy mismatch for {cls}")


def tier(f, kind, payload):
    origin = "utility" if kind=="T3" else "device"
    w0 = settle_wire(f)
    a = states(f,"before")
    cpu = combined.process_cpu(f.broker.proc.pid)
    label = combined.label(payload)
    seq = f.call(origin,"send_tier",kind,payload)
    if kind=="T1":
        f.call("utility","await_event","telemetry_received",{"workload":label})
    elif kind=="T2":
        f.call("device","wait_ack",label)
    else:
        f.call("utility","await_event","command_status_verified",{"sequence":seq,"status":"OK"})
    w1 = settle_wire(f)
    b = states(f,"after")
    e = event_list(b)
    start = at(e,"operation_start",origin,workload=label)
    topic = {"T1":"telemetry","T2":"alert","T3":"control"}[kind]
    m = {"payload_bytes":len(payload),"puback_ns":puback(e,origin,"grid/der_ctrl/der-0001/"+topic)-start}
    m.update(network(a,b,w0,w1))
    m.update(enrich_states(a,b,f.broker.proc.pid,cpu))
    if kind=="T1":
        m["receiver_ns"] = at(e,"telemetry_received","utility",workload=label)-start
        assert m["utility_inbox_rows_delta"] == 0
    elif kind=="T2":
        m["receiver_ns"] = at(e,"sqlite_inbox_committed","utility",workload=label,duplicate=False)-start
        m["ack_ns"] = at(e,"alert_ack_verified","device",workload=label)-start
        m["outbox_settled_ns"] = at(e,"outbox_ack_durable","device",workload=label)-start
        assert 0 < m["receiver_ns"] <= m["ack_ns"] <= m["outbox_settled_ns"]
        assert m["utility_inbox_rows_delta"] == 1 and b["device"]["state"]["outbox_count"]==0
    else:
        applied = at(e,"command_applied","device",workload=label)
        m["receiver_ns"] = at(e,"command_applied_durable","device",sequence=seq)-start
        m["ack_ns"] = at(e,"command_status_verified","utility",sequence=seq,status="OK")-start
        assert start < applied <= start + m["receiver_ns"] <= start + m["ack_ns"]
        for event in ("command_sign","issuer_reverify","command_verify"):
            span = one(e,event)
            assert span["valid"] and span["signature_bytes"]==3309
            m[event+"_ns"],m[event+"_cpu_ns"] = span["duration_ns"],span["thread_cpu_ns"]
        m["signature_bytes"] = one(e,"command_sign")["signature_bytes"]
    verify_states(b,"DER")
    return {"case":kind,"outcome":"success","metrics":m,"events":e,"before":a_state(a),"after":a_state(b)}


def a_state(snaps):
    return {r:s["state"] for r,s in snaps.items()}


def setup(f, ident):
    zero = f.stream_totals()
    t = perf_counter_ns()
    for role in ROLES:
        f.boot(role)
        assert not f.call(role,"connect")
    f.call("device","establish")
    p = combined.body(ident,"first-alert")
    f.call("device","send_alert",p)
    f.call("device","wait_ack",combined.label(p))
    for role in ROLES:
        f.call(role,"cache_ready")
    end = settle_wire(f)
    b=states(f,"after")
    e=event_list(b)
    start=at(e,"e2e_start","device")
    final=at(e,"e2e_final_verified","device")
    m={"payload_bytes":len(p),"e2e_elapsed_ns":final-start,"startup_to_first_accept_ns":
       at(e,"sqlite_inbox_committed","utility",workload=combined.label(p),duplicate=False)-t,
       "startup_to_app_ack_ns":at(e,"alert_ack_verified","device",workload=combined.label(p))-t,
       "first_alert_puback_after_start_ns":puback(e,"device","grid/der_ctrl/der-0001/alert")-t}
    for role in ROLES:
        tcp = at(e,"tcp_start",role)
        tls = at(e,"tls_client_complete",role)
        conn = at(e,"mqtt_connack",role)
        sub = at(e,"required_subscriptions_ready",role)
        assert tcp <= at(e,"tls_start",role) < tls <= conn <= sub <= start < final
        m[role+"_tcp_connect_ns"]=at(e,"tcp_connected",role)-tcp
        m[role+"_tls_ns"]=tls-at(e,"tls_start",role)
        m[role+"_connack_after_tls_ns"]=conn-tls
        m[role+"_suback_after_connack_ns"]=sub-conn
        m[role+"_ready_from_connect_ns"]=sub-tcp
    assert {e1["message"] for e1 in e if e1["event"]=="e2e_publish"}=={"CH","SH","DF","NT"}
    assert b["utility"]["state"]["inbox_rows"]==1 and b["device"]["state"]["outbox_count"]==0
    verify_states(b,"DER")
    m.update(network({},b,zero,end,ROLES))
    return {"case":"setup","outcome":"success","metrics":m,"events":e,"after":a_state(b),"startup_ns":t}


def objective1(ident, reps, seed, write):
    with ExitStack() as scope:
        f=Fixture(scope,"O1",enroll=False)
        write(setup(f,ident),0)
        rng=random.Random(seed)
        for rep in range(reps):
            tiers=["T1","T2","T3"]
            rng.shuffle(tiers)
            payload=combined.body(f"{ident}.{rep}","matched")
            for kind in tiers:
                write(tier(f,kind,payload),rep)


def objective3(case,ident):
    workload,mode=case.split("/")
    restart = "warm" if workload=="warm" else "device" if workload.startswith("loss-") else "both"
    missing = workload.split("-")[1] if workload.startswith("loss-") else None
    tls,e2e = combined.MODES[mode]
    with ExitStack() as scope:
        f=Fixture(scope,"O3",tls,e2e)
        outcome,m,ev=f.attempt(restart,"queued" if workload=="queued" else "live",ident,
                               tls and missing!="tls",e2e and missing!="e2e",missing=missing)
        before={r:f.snapshots[r][0] for r in ROLES}
        after={r:f.snapshots[r][-1] for r in ROLES}
        verify_states(after,"meter")
        mark = one(ev,"observed_modes","controller")
        digest=combined.label(combined.body(ident,"primary"))
        accepted=at(ev,"alert_accepted","utility",workload=digest,duplicate=False)
        t=accepted-m["alert_accept_ns"]
        m["sqlite_accept_ns"]=at(ev,"sqlite_inbox_committed","utility",workload=digest,duplicate=False)-t
        assert 0<m["sqlite_accept_ns"]<=m["alert_ack_verified_ns"]<=m["durable_recovery_ns"]
        assert after["utility"]["state"]["inbox_rows"]-before["utility"]["state"]["inbox_rows"]==1
        assert after["device"]["state"]["outbox_count"]==0
        restart_roles=[] if restart=="warm" else combined.RESTARTS[restart]
        actual={}
        for r in ROLES:
            st=after[r]["state"]
            actual[r]="retained" if r not in mark["tls_reused"] else "resumed" if mark["tls_reused"][r] else "full"
            if r in mark["tls_reused"]:
                assert mark["tls_reused"][r]==st["tls_reused"]
                assert at(ev,"required_subscriptions_ready",r)>=at(ev,"tls_client_complete",r)
            else:
                assert r=="utility" and restart in ("warm","device")
            for direction in ("to_broker","from_broker"):
                k="mqtt_"+direction+"_bytes"
                m[r+"_"+k]=st[k]-(0 if r in restart_roles else before[r]["state"][k])
            m[r+"_rss_after_bytes"]=st["rss_bytes"]
        m["broker_rss_after_bytes"]=rss(f.broker.proc.pid)
        if restart=="warm":
            assert before["device"]["state"]["session_label"]==after["device"]["state"]["session_label"]
        else:
            assert (mark["e2e"]=="resumed")==after["utility"]["state"]["resumed_parent"]
        message="DF" if workload=="queued" else None
        topic=combined.topics.hs_up(combined.DID) if message else combined.topics.alert(combined.DEVICE_CLASS,combined.DID)
        m["workload_puback_ns"]=puback(ev,"device",topic,message)-t
        m["payload_bytes"]=64
        return {"case":case,"outcome":outcome,"metrics":m,"events":ev,"before":a_state(before),"after":a_state(after),
                "actual_tls":actual,"actual_e2e":mark["e2e"],"missing":missing,"recovery_start_ns":t}
