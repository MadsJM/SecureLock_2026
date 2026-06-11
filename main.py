import network
import urequests
import ujson
import time
from machine import Pin, PWM, I2C
import neopixel
from mpu6050 import MPU6050

# ---------- Konfiguration ----------
WIFI_SSID      = "Mads Janum Magnusson's Iphone"       # <-- udfyld
WIFI_PASSWORD  = "Z2OE-HV6D-MEsB-GHjH"       # <-- udfyld
SERVER_URL = "http://172.20.10.2:5000"  # <-- din laptops IP

USER_ID        = "mads"
RELAY_PIN      = 26
NEOPIXEL_PIN   = 25
NEOPIXEL_COUNT = 12
BUZZER_PIN     = 27
UNLOCK_SECONDS = 3

# AID skal matche res/xml/apduservice.xml i Android-appen
SECURELOCK_AID = bytes([0xF0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06])

# APDU-kommandokoder (aftalt med SecureLockHCEService.java)
CMD_GET_USER_ID   = 0x01
CMD_SET_NONCE     = 0x02
CMD_GET_SIGNATURE = 0x03

# ---------- Hardware setup ----------
relay  = Pin(RELAY_PIN, Pin.OUT, value=0)
led    = neopixel.NeoPixel(Pin(NEOPIXEL_PIN), NEOPIXEL_COUNT)
buzzer = PWM(Pin(BUZZER_PIN), freq=1000, duty=0)
i2c    = I2C(0, sda=Pin(21), scl=Pin(22), freq=100000)
mpu    = MPU6050(i2c)


# =====================================================================
# PN532 I2C-driver 
# =====================================================================

class PN532:
   
    ADDR = 0x24
    ACK  = b"\x00\x00\xFF\x00\xFF\x00"

    def __init__(self, i2c):
        self.i2c = i2c

    # ---- lavniveau ----

    def _write_frame(self, payload):
        length = len(payload)
        frame = bytearray([0x00, 0x00, 0xFF, length, (0x100 - length) & 0xFF])
        frame += payload
        frame.append((0x100 - (sum(payload) & 0xFF)) & 0xFF)  # DCS
        frame.append(0x00)
        self.i2c.writeto(self.ADDR, frame)

    def _ready(self):
        try:
            return self.i2c.readfrom(self.ADDR, 1)[0] == 0x01
        except OSError:
            return False

    def _wait_ready(self, timeout_ms=1000):
        t0 = time.ticks_ms()
        while time.ticks_diff(time.ticks_ms(), t0) < timeout_ms:
            if self._ready():
                return True
            time.sleep_ms(10)
        return False

    def _read_data(self, n):
        return self.i2c.readfrom(self.ADDR, n + 1)[1:]

    def _read_ack(self):
        return self._read_data(6) == self.ACK

    def call(self, command, params=b"", response_len=64, timeout_ms=1000):
        """
        Send kommando, vent på ACK, vent på svar, returner svardata
        eller None ved fejl/timeout.
        """
        payload = bytes([0xD4, command]) + bytes(params)
        self._write_frame(payload)
        if not self._wait_ready(timeout_ms):
            return None
        if not self._read_ack():
            return None
        if not self._wait_ready(timeout_ms):
            return None
        raw = self._read_data(response_len)
        # Find framestart 00 00 FF
        for i in range(len(raw) - 2):
            if raw[i] == 0x00 and raw[i+1] == 0x00 and raw[i+2] == 0xFF:
                length = raw[i+3]
                start = i + 5  # spring LEN, LCS og TFI(D5) over
                if raw[start] != command + 1:
                    return None
                return raw[start + 1 : start + length - 1]
        return None

    # ---- højniveau ----

    def firmware_version(self):
        """Returner (IC, Ver, Rev, Support) eller None."""
        r = self.call(0x02, response_len=16)
        return tuple(r[:4]) if r else None

    def sam_configure(self):
        """Normal mode - kræves før InListPassiveTarget."""
        return self.call(0x14, b"\x01\x00\x01", response_len=8) is not None

    def detect_target(self, timeout_ms=500):
        """
        InListPassiveTarget: led efter ISO14443A-target (telefon i HCE-mode).
        Returner True hvis et target er valgt (Tg=1).
        """
        r = self.call(0x4A, b"\x01\x00", response_len=32, timeout_ms=timeout_ms)
        return r is not None and len(r) > 0 and r[0] == 1

    def apdu(self, apdu_bytes, timeout_ms=2000):
        """
        InDataExchange: send APDU til target 1, returner svardata
        inkl. statusord (SW1 SW2) eller None.
        """
        r = self.call(0x40, b"\x01" + bytes(apdu_bytes),
                      response_len=255, timeout_ms=timeout_ms)
        if r is None or len(r) < 1 or r[0] != 0x00:  # r[0] = PN532 statuskode
            return None
        return r[1:]


nfc = PN532(i2c)


# ---------- Hjælpefunktioner ----------

def set_led(r, g, b):
    for i in range(NEOPIXEL_COUNT):
        led[i] = (r, g, b)
    led.write()

def beep(freq=1000, ms=200):
    buzzer.freq(freq)
    buzzer.duty(512)
    time.sleep_ms(ms)
    buzzer.duty(0)

def unlock():
    relay.value(1)
    set_led(0, 255, 0)
    beep(1500, 100)
    time.sleep(UNLOCK_SECONDS)
    relay.value(0)
    set_led(0, 0, 0)

def deny():
    set_led(255, 0, 0)
    beep(400, 500)
    time.sleep(1)
    set_led(0, 0, 0)

def connect_wifi():
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)
    wlan.connect(WIFI_SSID, WIFI_PASSWORD)
    print("Connecting to WiFi", end="")
    while not wlan.isconnected():
        print(".", end="")
        time.sleep(0.5)
    print("\nConnected:", wlan.ifconfig()[0])


# ---------- Tamper-detektion ----------

def get_orientation():
    return mpu.accel.xyz

def check_tamper(baseline, threshold=1.5):
    c = get_orientation()
    return (abs(c[0]-baseline[0]) + abs(c[1]-baseline[1])
            + abs(c[2]-baseline[2])) > threshold


# ---------- NFC / APDU-flow mod telefonen ----------

def select_aid():
    """SELECT AID: 00 A4 04 00 Lc AID 00 - starter HCE-servicen på telefonen."""
    apdu = bytes([0x00, 0xA4, 0x04, 0x00, len(SECURELOCK_AID)]) + SECURELOCK_AID + b"\x00"
    resp = nfc.apdu(apdu)
    return resp is not None and resp[-2:] == b"\x90\x00"

def get_user_id_from_phone():
    resp = nfc.apdu(bytes([0x00, CMD_GET_USER_ID, 0x00, 0x00]))
    if resp and resp[-2:] == b"\x90\x00" and len(resp) > 2:
        return resp[:-2].decode("utf-8")
    return None

def send_nonce_to_phone(nonce):
    data = nonce.encode("utf-8")
    apdu = bytes([0x00, CMD_SET_NONCE, 0x00, 0x00, len(data)]) + data
    resp = nfc.apdu(apdu)
    return resp is not None and resp[-2:] == b"\x90\x00"

def read_signature_from_phone(timeout_s=15):
    """
    Poll telefonen for signaturen. Brugeren skal nå at gennemføre
    biometri, så der ventes op til timeout_s sekunder.
    Telefonen svarer 0x6400 = "ikke klar endnu".
    """
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        resp = nfc.apdu(bytes([0x00, CMD_GET_SIGNATURE, 0x00, 0x00]))
        if resp is None:
            return None          # forbindelse tabt (telefon fjernet)
        if resp[-2:] == b"\x90\x00" and len(resp) > 2:
            return resp[:-2].decode("utf-8")
        time.sleep_ms(300)       # 0x6400: biometri afventer - prøv igen
    return None


# ---------- Server-kommunikation ----------

def get_nonce(user_id):
    try:
        r = urequests.get("{}/nonce?user_id={}".format(SERVER_URL, user_id))
        data = r.json()
        r.close()
        return data.get("nonce")
    except Exception as e:
        print("ServerError at Nonce:", e)
        return None

def verify_signature(nonce, signature):
    try:
        body = ujson.dumps({"nonce": nonce, "signature": signature})
        r = urequests.post(SERVER_URL + "/verify", data=body,
                           headers={"Content-Type": "application/json"})
        data = r.json()
        r.close()
        return data.get("access", False)
    except Exception as e:
        print("ServerError at Verify:", e)
        return False   # default deny


# ---------- Hovedprogram ----------

def main():
    connect_wifi()

    fw = nfc.firmware_version()
    if fw is None:
        print("FEJL: PN532 Not Responding - Check Toggle Switch (SW1 ON, SW2 OFF) og I2C-wires")
        set_led(255, 80, 0)   # orange = hardwarefejl
        return
    print("PN532 firmware: IC=0x{:02X} ver {}.{}".format(fw[0], fw[1], fw[2]))
    nfc.sam_configure()

    baseline = get_orientation()
    print("Tamper-baseline:", baseline)
    print("SecureLock Ready.")
    set_led(0, 0, 30)   # svagt blåt = klar

    while True:
        # 1) Tamper-tjek
        if check_tamper(baseline):
            print("TAMPER DETECTED!")
            set_led(255, 0, 0)
            beep(200, 1000)
            time.sleep(2)
            baseline = get_orientation()
            set_led(0, 0, 30)
            continue

        # 2) Vent på telefon
        if not nfc.detect_target(timeout_ms=300):
            continue

        print("Telephone Registrered")
        set_led(0, 0, 255)   # blaat = behandler

        # 3) SELECT AID -> start HCE-servicen paa telefonen
        if not select_aid():
            print("SELECT AID Failed")
            deny(); set_led(0, 0, 30); continue

        # 4) Hent bruger-id fra telefonen
        user_id = get_user_id_from_phone()
        if not user_id:
            print("Could Not Read user_id")
            deny(); set_led(0, 0, 30); continue
        print("User:", user_id)

        # 5) Hent nonce fra serveren
        nonce = get_nonce(user_id)
        if not nonce:
            print("No Nonce From Server (default deny)")
            deny(); set_led(0, 0, 30); continue

        # 6) Send nonce til telefonen
        if not send_nonce_to_phone(nonce):
            print("Could Not Send Nonce To Phone")
            deny(); set_led(0, 0, 30); continue

        # 7) Vent på signatur (brugeren gennemfoerer biometri)
        print("Waiting for biometric and signature...")
        signature = read_signature_from_phone()
        if not signature:
            print("No signature received")
            deny(); set_led(0, 0, 30); continue

        # 8) Verificer med serveren
        if verify_signature(nonce, signature):
            print("Access Granted!")
            unlock()
        else:
            print("Access Denied")
            deny()

        set_led(0, 0, 30)
        time.sleep(1)


main()
