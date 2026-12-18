#!/usr/bin/env python3
"""Dual-Mode Mock Bluetooth ELM327 Dongle (Classic SPP + BLE GATT) for CANopy.

Exposes any CANopy brand emulator (`canopy emu <brand>`) as a real Bluetooth
OBD-II adapter on Linux BlueZ so Android apps (Torque Pro, Car Scanner,
FORScan Lite, Dr. Prius, Hybrid Assistant, BimmerLink, OBD Fusion, etc.) can
pair, connect, and run full diagnostics while every AT command, bus frame, and
discrepancy is recorded to JSONL.

Supported Bluetooth transports (both active simultaneously by default):
  1. Bluetooth Classic SPP (RFCOMM Serial Port Profile, UUID 00001101-...)
  2. BLE GATT ELM327 UART:
     - Service 0000fff0-... (FFF1 notify/read, FFF2 write/write-without-response)
     - Service 000018f0-... (2AF0 notify/read, 2AF1 write/write-without-response)

Usage:
  python3 tools/bt_elm327.py jlr --name OBDII --session-dir .local/bt-sessions/jlr-01
  python3 tools/bt_elm327.py toyota --name OBDII --strict-ro
  python3 tools/bt_elm327.py jlr --self-test
"""

import argparse
import os
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib


BLUEZ_SERVICE = "org.bluez"
ADAPTER_IFACE = "org.bluez.Adapter1"
DBUS_OM_IFACE = "org.freedesktop.DBus.ObjectManager"
DBUS_PROP_IFACE = "org.freedesktop.DBus.Properties"
PROFILE_MGR_IFACE = "org.bluez.ProfileManager1"
PROFILE_IFACE = "org.bluez.Profile1"
GATT_MGR_IFACE = "org.bluez.GattManager1"
GATT_SERVICE_IFACE = "org.bluez.GattService1"
GATT_CHRC_IFACE = "org.bluez.GattCharacteristic1"
LE_ADV_MGR_IFACE = "org.bluez.LEAdvertisingManager1"
LE_ADV_IFACE = "org.bluez.LEAdvertisement1"
AGENT_MGR_IFACE = "org.bluez.AgentManager1"
AGENT_IFACE = "org.bluez.Agent1"

SPP_UUID = "00001101-0000-1000-8000-00805f9b34fb"
FFF0_SVC_UUID = "0000fff0-0000-1000-8000-00805f9b34fb"
FFF1_NOTIFY_UUID = "0000fff1-0000-1000-8000-00805f9b34fb"
FFF2_WRITE_UUID = "0000fff2-0000-1000-8000-00805f9b34fb"

V18F0_SVC_UUID = "000018f0-0000-1000-8000-00805f9b34fb"
V2AF0_NOTIFY_UUID = "00002af0-0000-1000-8000-00805f9b34fb"
V2AF1_WRITE_UUID = "00002af1-0000-1000-8000-00805f9b34fb"

ROOT = Path(__file__).resolve().parent.parent


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_adapter(bus: dbus.SystemBus, adapter_name: str | None = None) -> str:
    om = dbus.Interface(bus.get_object(BLUEZ_SERVICE, "/"), DBUS_OM_IFACE)
    objs = om.GetManagedObjects()
    for path, ifaces in sorted(objs.items()):
        if ADAPTER_IFACE in ifaces:
            if adapter_name is None or path.endswith("/" + adapter_name):
                return str(path)
    raise RuntimeError(f"No BlueZ adapter found (requested={adapter_name})")


class ElmTcpSession:
    """Thread-safe persistent TCP client to the local `canopy emu` ELM327 server."""

    def __init__(self, host: str, port: int, tag: str):
        self.host = host
        self.port = port
        self.tag = tag
        self.lock = threading.Lock()
        self.sock: socket.socket | None = None

    def _ensure_connected(self):
        if self.sock is None:
            s = socket.create_connection((self.host, self.port), timeout=5.0)
            s.settimeout(3.0)
            self.sock = s

    def exchange_line(self, cmd_line: str) -> bytes:
        with self.lock:
            self._ensure_connected()
            assert self.sock is not None
            wire = (cmd_line + "\r").encode("ascii", errors="ignore")
            try:
                self.sock.sendall(wire)
                buf = bytearray()
                while True:
                    chunk = self.sock.recv(4096)
                    if not chunk:
                        raise ConnectionError("canopy emu closed TCP connection")
                    buf.extend(chunk)
                    if buf.endswith(b">"):
                        break
                resp_preview = buf.decode("ascii", errors="replace").replace("\r", "\\r").replace("\n", "\\n")
                print(f"[{self.tag}] RX {cmd_line!r:24s} -> TX {resp_preview}", flush=True)
                return bytes(buf)
            except Exception:
                self.close_unlocked()
                raise

    def close_unlocked(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def close(self):
        with self.lock:
            self.close_unlocked()


# =============================================================================
# 1. Bluetooth Classic SPP (RFCOMM Serial Port Profile)
# =============================================================================


class ElmSppProfile(dbus.service.Object):
    """BlueZ Profile1 server for Bluetooth Classic SPP (RFCOMM)."""

    def __init__(self, bus, path: str, tcp_host: str, tcp_port: int):
        super().__init__(bus, path)
        self.tcp_host = tcp_host
        self.tcp_port = tcp_port

    @dbus.service.method(PROFILE_IFACE, in_signature="", out_signature="")
    def Release(self):
        print("[bt-spp] Profile released by BlueZ", flush=True)

    @dbus.service.method(PROFILE_IFACE, in_signature="oha{sv}", out_signature="")
    def NewConnection(self, device, fd, fd_properties):
        raw_fd = fd.take()
        print(f"[bt-spp] Android device connected: {device} (fd={raw_fd})", flush=True)
        t = threading.Thread(
            target=self._serve_rfcomm,
            args=(str(device), raw_fd),
            daemon=True,
        )
        t.start()

    @dbus.service.method(PROFILE_IFACE, in_signature="o", out_signature="")
    def RequestDisconnection(self, device):
        print(f"[bt-spp] Disconnection requested for {device}", flush=True)

    def _serve_rfcomm(self, device: str, rfcomm_fd: int):
        session = ElmTcpSession(self.tcp_host, self.tcp_port, f"SPP:{device.split('/')[-1]}")
        line_buf = bytearray()
        try:
            while True:
                rlist, _, _ = select.select([rfcomm_fd], [], [], 1.0)
                if not rlist:
                    continue
                data = os.read(rfcomm_fd, 1024)
                if not data:
                    break
                for b in data:
                    if b in (0x0D, 0x0A):
                        if not line_buf and b == 0x0A:
                            continue
                        cmd = line_buf.decode("ascii", errors="ignore")
                        line_buf.clear()
                        resp = session.exchange_line(cmd)
                        os.write(rfcomm_fd, resp)
                    elif len(line_buf) < 512:
                        line_buf.append(b)
        except OSError as exc:
            print(f"[bt-spp] Connection closed ({device}): {exc}", flush=True)
        finally:
            session.close()
            try:
                os.close(rfcomm_fd)
            except OSError:
                pass


# =============================================================================
# 2. Bluetooth Low Energy (BLE GATT UART Peripheral — FFF0 & 18F0)
# =============================================================================


class GattApplication(dbus.service.Object):
    def __init__(self, bus, path: str):
        super().__init__(bus, path)
        self.path = path
        self.services = []

    def add_service(self, svc):
        self.services.append(svc)

    @dbus.service.method(DBUS_OM_IFACE, out_signature="a{oa{sa{sv}}}")
    def GetManagedObjects(self):
        resp = {}
        for svc in self.services:
            resp[svc.get_path()] = svc.get_properties()
            for chrc in svc.characteristics:
                resp[chrc.get_path()] = chrc.get_properties()
        return resp


class GattService(dbus.service.Object):
    def __init__(self, bus, path: str, uuid: str, primary: bool = True):
        super().__init__(bus, path)
        self.path = path
        self.uuid = uuid
        self.primary = primary
        self.characteristics = []

    def get_path(self):
        return dbus.ObjectPath(self.path)

    def add_characteristic(self, chrc):
        self.characteristics.append(chrc)

    def get_properties(self):
        return {
            GATT_SERVICE_IFACE: {
                "UUID": self.uuid,
                "Primary": self.primary,
                "Characteristics": dbus.Array([c.get_path() for c in self.characteristics], signature="o"),
            }
        }

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != GATT_SERVICE_IFACE:
            raise dbus.exceptions.DBusException("org.freedesktop.DBus.Error.InvalidArgs")
        return self.get_properties()[GATT_SERVICE_IFACE]


class ElmNotifyCharacteristic(dbus.service.Object):
    def __init__(self, bus, path: str, uuid: str, service: GattService):
        super().__init__(bus, path)
        self.path = path
        self.uuid = uuid
        self.service = service
        self.notifying = False
        self.value = b""

    def get_path(self):
        return dbus.ObjectPath(self.path)

    def get_properties(self):
        return {
            GATT_CHRC_IFACE: {
                "Service": self.service.get_path(),
                "UUID": self.uuid,
                "Flags": ["read", "notify"],
                "Descriptors": dbus.Array([], signature="o"),
            }
        }

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != GATT_CHRC_IFACE:
            raise dbus.exceptions.DBusException("org.freedesktop.DBus.Error.InvalidArgs")
        return self.get_properties()[GATT_CHRC_IFACE]

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="a{sv}", out_signature="ay")
    def ReadValue(self, options):
        return dbus.Array([dbus.Byte(b) for b in self.value], signature="y")

    @dbus.service.method(GATT_CHRC_IFACE)
    def StartNotify(self):
        self.notifying = True
        print(f"[bt-ble] Notifications enabled on {self.uuid}", flush=True)

    @dbus.service.method(GATT_CHRC_IFACE)
    def StopNotify(self):
        self.notifying = False
        print(f"[bt-ble] Notifications disabled on {self.uuid}", flush=True)

    @dbus.service.signal(DBUS_PROP_IFACE, signature="sa{sv}as")
    def PropertiesChanged(self, interface, changed, invalidated):
        pass

    def send_chunks(self, payload: bytes, chunk_size: int = 20):
        self.value = payload
        if not self.notifying:
            return
        for i in range(0, len(payload), chunk_size):
            chunk = payload[i : i + chunk_size]
            arr = dbus.Array([dbus.Byte(b) for b in chunk], signature="y")
            self.PropertiesChanged(GATT_CHRC_IFACE, {"Value": arr}, [])


class ElmWriteCharacteristic(dbus.service.Object):
    def __init__(
        self,
        bus,
        path: str,
        uuid: str,
        service: GattService,
        notify_chrc: ElmNotifyCharacteristic,
        session: ElmTcpSession,
    ):
        super().__init__(bus, path)
        self.path = path
        self.uuid = uuid
        self.service = service
        self.notify_chrc = notify_chrc
        self.session = session
        self.rx_buf = bytearray()

    def get_path(self):
        return dbus.ObjectPath(self.path)

    def get_properties(self):
        return {
            GATT_CHRC_IFACE: {
                "Service": self.service.get_path(),
                "UUID": self.uuid,
                "Flags": ["write", "write-without-response"],
                "Descriptors": dbus.Array([], signature="o"),
            }
        }

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != GATT_CHRC_IFACE:
            raise dbus.exceptions.DBusException("org.freedesktop.DBus.Error.InvalidArgs")
        return self.get_properties()[GATT_CHRC_IFACE]

    @dbus.service.method(GATT_CHRC_IFACE, in_signature="aya{sv}")
    def WriteValue(self, value, options):
        raw = bytes(int(b) for b in value)
        for b in raw:
            if b in (0x0D, 0x0A):
                if not self.rx_buf and b == 0x0A:
                    continue
                cmd = self.rx_buf.decode("ascii", errors="ignore")
                self.rx_buf.clear()
                resp = self.session.exchange_line(cmd)
                self.notify_chrc.send_chunks(resp)
            elif len(self.rx_buf) < 512:
                self.rx_buf.append(b)


class BleAdvertisement(dbus.service.Object):
    def __init__(self, bus, path: str, local_name: str, service_uuids: list[str]):
        super().__init__(bus, path)
        self.path = path
        self.local_name = local_name
        self.service_uuids = service_uuids

    def get_path(self):
        return dbus.ObjectPath(self.path)

    @dbus.service.method(DBUS_PROP_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != LE_ADV_IFACE:
            raise dbus.exceptions.DBusException("org.freedesktop.DBus.Error.InvalidArgs")
        return {
            "Type": "peripheral",
            "ServiceUUIDs": dbus.Array(self.service_uuids, signature="s"),
            "LocalName": dbus.String(self.local_name),
            "Includes": dbus.Array(["tx-power"], signature="s"),
        }

    @dbus.service.method(LE_ADV_IFACE, in_signature="", out_signature="")
    def Release(self):
        print("[bt-ble] Advertisement released by BlueZ", flush=True)


# =============================================================================
# 3. Optional Auto-Pair Agent (PIN "1234" / JustWorks for Android pairing)
# =============================================================================


class ElmPairingAgent(dbus.service.Object):
    def __init__(self, bus, path: str, pin: str = "1234"):
        super().__init__(bus, path)
        self.pin = pin

    @dbus.service.method(AGENT_IFACE, in_signature="", out_signature="")
    def Release(self):
        pass

    @dbus.service.method(AGENT_IFACE, in_signature="o", out_signature="s")
    def RequestPinCode(self, device):
        print(f"[bt-pair] Providing PIN {self.pin} to {device}", flush=True)
        return self.pin

    @dbus.service.method(AGENT_IFACE, in_signature="ou", out_signature="")
    def RequestConfirmation(self, device, passkey):
        print(f"[bt-pair] Auto-confirming SSP passkey {passkey:06d} for {device}", flush=True)

    @dbus.service.method(AGENT_IFACE, in_signature="o", out_signature="")
    def RequestAuthorization(self, device):
        print(f"[bt-pair] Auto-authorizing {device}", flush=True)

    @dbus.service.method(AGENT_IFACE, in_signature="os", out_signature="")
    def AuthorizeService(self, device, uuid):
        print(f"[bt-pair] Authorizing service {uuid} for {device}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="CANopy Dual-Mode Mock Bluetooth ELM327 Dongle")
    parser.add_argument("brand", help="Brand slug (e.g. jlr, toyota, nissan, vag, bmw, obd)")
    parser.add_argument("--name", default="OBDII", help="Bluetooth adapter alias / BLE advertised name (default: OBDII)")
    parser.add_argument("--adapter", default=None, help="BlueZ adapter name (e.g. hci0)")
    parser.add_argument("--session-dir", default=None, help="Directory to store raw_at.jsonl, trace.jsonl, discrepancies.jsonl")
    parser.add_argument("--strict-ro", action="store_true", help="Block mutating OBD/UDS commands (default: oracle full actions)")
    parser.add_argument("--no-ble", action="store_true", help="Disable BLE GATT UART (Classic SPP only)")
    parser.add_argument("--no-spp", action="store_true", help="Disable Classic SPP (BLE GATT only)")
    parser.add_argument("--auto-pair", action="store_true", help="Register a JustWorks/PIN-1234 BlueZ pairing agent")
    parser.add_argument("--canopy-bin", default=None, help="Path to compiled canopy binary")
    parser.add_argument("--self-test", action="store_true", help="Register SPP+BLE on BlueZ, verify health, then cleanly tear down")
    args = parser.parse_args()

    canopy_bin = Path(args.canopy_bin) if args.canopy_bin else (ROOT / "target" / "debug" / "canopy")
    if not canopy_bin.exists():
        raise SystemExit(f"canopy binary not found at {canopy_bin}; run `cargo build -p canopy-cli` first.")

    session_dir = Path(args.session_dir) if args.session_dir else (ROOT / ".local" / "bt-sessions" / f"{args.brand}-{int(time.time())}")
    session_dir.mkdir(parents=True, exist_ok=True)
    tcp_port = pick_free_port()

    emu_cmd = [
        str(canopy_bin),
        "emu",
        args.brand,
        "--bind",
        f"127.0.0.1:{tcp_port}",
        "--session-dir",
        str(session_dir),
    ]
    emu_cmd.append("--strict-ro" if args.strict_ro else "--oracle")
    emu_proc = subprocess.Popen(emu_cmd)
    time.sleep(0.25)
    if emu_proc.poll() is not None:
        raise SystemExit(f"canopy emu failed to start (exit={emu_proc.returncode})")

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    adapter_path = find_adapter(bus, args.adapter)
    adapter_obj = bus.get_object(BLUEZ_SERVICE, adapter_path)
    adapter_props = dbus.Interface(adapter_obj, DBUS_PROP_IFACE)

    orig_alias = str(adapter_props.Get(ADAPTER_IFACE, "Alias"))
    orig_discoverable = bool(adapter_props.Get(ADAPTER_IFACE, "Discoverable"))
    orig_pairable = bool(adapter_props.Get(ADAPTER_IFACE, "Pairable"))

    spp_path = "/org/canopy/elm327/spp"
    gatt_path = "/org/canopy/elm327/gatt"
    adv_path = "/org/canopy/elm327/adv0"
    agent_path = "/org/canopy/elm327/agent"

    registered_spp = False
    registered_gatt = False
    registered_adv = False
    registered_agent = False

    ble_session = ElmTcpSession("127.0.0.1", tcp_port, "BLE")
    mainloop = GLib.MainLoop()

    def shutdown(*_):
        if mainloop.is_running():
            mainloop.quit()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        adapter_props.Set(ADAPTER_IFACE, "Powered", dbus.Boolean(True))
        if not args.self_test:
            adapter_props.Set(ADAPTER_IFACE, "Alias", dbus.String(args.name))
            adapter_props.Set(ADAPTER_IFACE, "Pairable", dbus.Boolean(True))
            adapter_props.Set(ADAPTER_IFACE, "DiscoverableTimeout", dbus.UInt32(0))
            adapter_props.Set(ADAPTER_IFACE, "Discoverable", dbus.Boolean(True))

        if args.auto_pair:
            agent = ElmPairingAgent(bus, agent_path, pin="1234")
            agent_mgr = dbus.Interface(bus.get_object(BLUEZ_SERVICE, "/org/bluez"), AGENT_MGR_IFACE)
            agent_mgr.RegisterAgent(agent_path, "NoInputNoOutput")
            agent_mgr.RequestDefaultAgent(agent_path)
            registered_agent = True
            print("[bt-pair] Auto-pair agent registered (JustWorks / PIN 1234)", flush=True)

        if not args.no_spp:
            profile_mgr = dbus.Interface(bus.get_object(BLUEZ_SERVICE, "/org/bluez"), PROFILE_MGR_IFACE)
            _spp = ElmSppProfile(bus, spp_path, "127.0.0.1", tcp_port)
            profile_mgr.RegisterProfile(
                spp_path,
                SPP_UUID,
                {
                    "Name": dbus.String("CANopy ELM327 SPP"),
                    "Role": dbus.String("server"),
                    "Channel": dbus.UInt16(1),
                    "AutoConnect": dbus.Boolean(True),
                },
            )
            registered_spp = True
            print(f"[bt-spp] Registered Classic SPP (UUID {SPP_UUID}, RFCOMM ch 1)", flush=True)

        if not args.no_ble:
            gatt_app = GattApplication(bus, gatt_path)

            # Standard FFF0 ELM327 BLE GATT service (Car Scanner, Veepeak, Vgate)
            svc_fff0 = GattService(bus, f"{gatt_path}/svc0", FFF0_SVC_UUID, True)
            chrc_fff1 = ElmNotifyCharacteristic(bus, f"{gatt_path}/svc0/chrc0", FFF1_NOTIFY_UUID, svc_fff0)
            chrc_fff2 = ElmWriteCharacteristic(bus, f"{gatt_path}/svc0/chrc1", FFF2_WRITE_UUID, svc_fff0, chrc_fff1, ble_session)
            svc_fff0.add_characteristic(chrc_fff1)
            svc_fff0.add_characteristic(chrc_fff2)
            gatt_app.add_service(svc_fff0)

            # Secondary 18F0 BLE GATT service (OBDLink CX / BimmerLink / Vgate iCar Pro)
            svc_18f0 = GattService(bus, f"{gatt_path}/svc1", V18F0_SVC_UUID, True)
            chrc_2af0 = ElmNotifyCharacteristic(bus, f"{gatt_path}/svc1/chrc0", V2AF0_NOTIFY_UUID, svc_18f0)
            chrc_2af1 = ElmWriteCharacteristic(bus, f"{gatt_path}/svc1/chrc1", V2AF1_WRITE_UUID, svc_18f0, chrc_2af0, ble_session)
            svc_18f0.add_characteristic(chrc_2af0)
            svc_18f0.add_characteristic(chrc_2af1)
            gatt_app.add_service(svc_18f0)

            gatt_mgr = dbus.Interface(adapter_obj, GATT_MGR_IFACE)
            gatt_ready = {"ok": False, "err": None}

            def on_gatt_ok():
                gatt_ready["ok"] = True
                print(f"[bt-ble] Registered BLE GATT services (FFF0 + 18F0) on {adapter_path}", flush=True)

            def on_gatt_err(e):
                gatt_ready["err"] = str(e)
                print(f"[bt-ble] GATT registration error: {e}", flush=True)
                shutdown()

            gatt_mgr.RegisterApplication(gatt_path, {}, reply_handler=on_gatt_ok, error_handler=on_gatt_err)
            registered_gatt = True

            adv = BleAdvertisement(bus, adv_path, args.name, [FFF0_SVC_UUID, V18F0_SVC_UUID])
            adv_mgr = dbus.Interface(adapter_obj, LE_ADV_MGR_IFACE)
            adv_ready = {"ok": False, "err": None}

            def on_adv_ok():
                adv_ready["ok"] = True
                print(f"[bt-ble] Advertising BLE peripheral name={args.name!r} on {adapter_path}", flush=True)

            def on_adv_err(e):
                adv_ready["err"] = str(e)
                print(f"[bt-ble] BLE advertisement error: {e}", flush=True)
                shutdown()

            adv_mgr.RegisterAdvertisement(adv.get_path(), {}, reply_handler=on_adv_ok, error_handler=on_adv_err)
            registered_adv = True

        print(
            f"\n=== CANopy Mock Bluetooth ELM327 Ready ===\n"
            f"  Adapter:     {adapter_path} (alias={args.name!r})\n"
            f"  Brand:       {args.brand} ({'strict-ro' if args.strict_ro else 'oracle'})\n"
            f"  Session log: {session_dir}\n"
            f"    - raw_at.jsonl        (every AT command & reply)\n"
            f"    - trace.jsonl         (every OBD/UDS CAN exchange)\n"
            f"    - discrepancies.jsonl (unrouted IDs, unknown PIDs/DIDs, mutations)\n"
            f"  Press Ctrl+C to stop and restore Bluetooth adapter settings.\n",
            flush=True,
        )

        if args.self_test:
            # Verify TCP emulator roundtrip + allow BlueZ async GATT/Adv callbacks to complete
            resp = ble_session.exchange_line("ATZ")
            assert b"ELM327" in resp, f"unexpected ATZ reply: {resp}"
            GLib.timeout_add(1500, lambda: (shutdown(), False)[1])

        mainloop.run()

        if args.self_test and not args.no_ble:
            assert gatt_ready["ok"], f"GATT registration did not succeed: {gatt_ready['err']}"
            assert adv_ready["ok"], f"BLE advertisement did not succeed: {adv_ready['err']}"
            print("[PASS] Bluetooth Classic SPP + BLE GATT + LE Advertisement self-test succeeded!", flush=True)
    finally:
        ble_session.close()
        if registered_adv:
            try:
                dbus.Interface(adapter_obj, LE_ADV_MGR_IFACE).UnregisterAdvertisement(adv_path)
            except Exception:
                pass
        if registered_gatt:
            try:
                dbus.Interface(adapter_obj, GATT_MGR_IFACE).UnregisterApplication(gatt_path)
            except Exception:
                pass
        if registered_spp:
            try:
                dbus.Interface(bus.get_object(BLUEZ_SERVICE, "/org/bluez"), PROFILE_MGR_IFACE).UnregisterProfile(spp_path)
            except Exception:
                pass
        if registered_agent:
            try:
                dbus.Interface(bus.get_object(BLUEZ_SERVICE, "/org/bluez"), AGENT_MGR_IFACE).UnregisterAgent(agent_path)
            except Exception:
                pass
        if not args.self_test:
            try:
                adapter_props.Set(ADAPTER_IFACE, "Alias", dbus.String(orig_alias))
                adapter_props.Set(ADAPTER_IFACE, "Discoverable", dbus.Boolean(orig_discoverable))
                adapter_props.Set(ADAPTER_IFACE, "Pairable", dbus.Boolean(orig_pairable))
            except Exception:
                pass
        emu_proc.terminate()
        try:
            emu_proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            emu_proc.kill()


if __name__ == "__main__":
    main()
