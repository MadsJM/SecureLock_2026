"""
SecureLock - ESP32 firmware
MicroPython

Tilslutning:
  RC522 til ESP32 via SPI:
    SDA/CS -> GPIO 5
    SCK    -> GPIO 18
    MOSI   -> GPIO 23
    MISO   -> GPIO 19
    RST    -> GPIO 4
    VCC    -> 3.3V
    GND    -> GND

  SONGLE SRD-05VDC relæmodul:
    IN  -> GPIO 26
    +   -> 5V (ESP32 VIN)
    -   -> GND

  NeoPixel ring (12 pixels):
    DI  -> GPIO 25 (via 470Ω modstand)
    5V  -> 5V (ESP32 VIN)
    GND -> GND

  Buzzer (passiv):
    S   -> GPIO 27
    +   -> 3.3V
    -   -> GND

  MPU-6050 via I2C:
    SDA -> GPIO 21
    SCL -> GPIO 22
    VCC -> 3.3V
    GND -> GND
    AD0 -> GND (adresse 0x68)
"""

import network
import urequests
import ujson
import time
from machine import Pin, PWM, I2C, SPI
import neopixel
from mpu6050 import MPU6050

# ---------- Konfiguration ----------
WIFI_SSID      = ""       # <-- WiFi navn
WIFI_PASSWORD  = "DitPassword"      # <-- kodeord
SERVER_URL     = "http://192.168.1.100:5000"  # <-- laptops IP

RELAY_PIN      = 26
NEOPIXEL_PIN   = 25
NEOPIXEL_COUNT = 12      # NeoPixel ring har 12 pixels
BUZZER_PIN     = 27
UNLOCK_SECONDS = 3       # Hvor længe relæet aktiveres

# ---------- Hardware setup ----------
relay   = Pin(RELAY_PIN, Pin.OUT, value=0)
led     = neopixel.NeoPixel(Pin(NEOPIXEL_PIN), NEOPIXEL_COUNT)
buzzer  = PWM(Pin(BUZZER_PIN), freq=1000, duty=0)
i2c     = I2C(0, sda=Pin(21), scl=Pin(22), freq=400000)
mpu     = MPU6050(i2c)

# RC522 via SPI
spi = SPI(1, baudrate=1000000, polarity=0, phase=0,
          sck=Pin(18), mosi=Pin(23), miso=Pin(19))
cs  = Pin(5, Pin.OUT)
rst = Pin(4, Pin.OUT)

# ---------- Hjælpefunktioner ----------

def set_led(r, g, b):
    """ Sæt alle 12 pixels til samme farve. """
    for i in range(NEOPIXEL_COUNT):
        led[i] = (r, g, b)
    led.write()

def beep(freq=1000, ms=200):
    buzzer.freq(freq)
    buzzer.duty(512)
    time.sleep_ms(ms)
    buzzer.duty(0)

def unlock():
    """ Aktiver relæ og vis grøn LED i UNLOCK_SECONDS sekunder. """
    relay.value(1)
    set_led(0, 255, 0)   # Grøn = adgang givet
    beep(1500, 100)
    time.sleep(UNLOCK_SECONDS)
    relay.value(0)
    set_led(0, 0, 0)

def deny():
    """ Afvis adgang med rød LED og lavt bip. """
    set_led(255, 0, 0)   # Rød = afvist
    beep(400, 500)
    time.sleep(1)
    set_led(0, 0, 0)

def connect_wifi():
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)
    wlan.connect(WIFI_SSID, WIFI_PASSWORD)
    print("Forbinder til WiFi", end="")
    while not wlan.isconnected():
        print(".", end="")
        time.sleep(0.5)
    print("\nForbundet:", wlan.ifconfig()[0])

# ---------- RC522 SPI hjælpefunktioner ----------

def rc522_write_reg(reg, val):
    cs.value(0)
    spi.write(bytes([(reg << 1) & 0x7E, val]))
    cs.value(1)

def rc522_read_reg(reg):
    cs.value(0)
    spi.write(bytes([((reg << 1) & 0x7E) | 0x80]))
    result = spi.read(1)
    cs.value(1)
    return result[0]

def rc522_init():
    rst.value(0)
    time.sleep_ms(50)
    rst.value(1)
    time.sleep_ms(50)
    rc522_write_reg(0x01, 0x0F)   # SoftReset
    time.sleep_ms(50)
    rc522_write_reg(0x2A, 0x8D)   # Timer prescaler
    rc522_write_reg(0x2B, 0xE8)
    rc522_write_reg(0x2D, 30)
    rc522_write_reg(0x2C, 0)
    rc522_write_reg(0x15, 0x40)
    rc522_write_reg(0x11, 0x3D)
    rc522_write_reg(0x14, 0x01)   # Antenna on

def rc522_detect_card():
    """
    Returnér True hvis et NFC-kort/telefon er inden for rækkevidde.
    """
    rc522_write_reg(0x0D, 0x26)   # REQA kommando
    rc522_write_reg(0x01, 0x0C)   # Transceive
    rc522_write_reg(0x0D, 0x87)
    time.sleep_ms(10)
    irq = rc522_read_reg(0x04)
    err = rc522_read_reg(0x06)
    if irq & 0x20 and not (err & 0x1B):
        return True
    return False

# ---------- Tamper-detektion ----------

def get_orientation():
    return mpu.accel.xyz

def check_tamper(baseline, threshold=1.5):
    current = get_orientation()
    diff = (abs(current[0] - baseline[0]) +
            abs(current[1] - baseline[1]) +
            abs(current[2] - baseline[2]))
    return diff > threshold

# ---------- Server kommunikation ----------

def get_nonce(user_id):
    """ Hent engangskode fra serveren. """
    try:
        response = urequests.get(f"{SERVER_URL}/nonce?user_id={user_id}")
        data = response.json()
        response.close()
        return data.get("nonce")
    except Exception as e:
        print("Serverfejl ved nonce:", e)
        return None

def verify_signature(nonce, signature):
    """ Send signatur til serveren og få svar. """
    try:
        body = ujson.dumps({"nonce": nonce, "signature": signature})
        response = urequests.post(
            f"{SERVER_URL}/verify",
            data=body,
            headers={"Content-Type": "application/json"}
        )
        data = response.json()
        response.close()
        return data.get("access", False)
    except Exception as e:
        print("Serverfejl ved verify:", e)
        return False   # Default deny

# ---------- Hovedprogrammet ----------

def main():
    connect_wifi()
    rc522_init()
    print("RC522 initialiseret")

    baseline = get_orientation()
    print("Baseline orientering:", baseline)

    print("SecureLock klar.")
    set_led(0, 0, 50)   # Svagt blåt = klar og venter

    while True:
        # Tjek for manipulation
        if check_tamper(baseline):
            print("TAMPER DETEKTERET!")
            set_led(255, 0, 0)
            beep(200, 1000)
            time.sleep(2)
            baseline = get_orientation()
            set_led(0, 0, 50)
            continue

        # Vent på kort/telefon
        if not rc522_detect_card():
            time.sleep_ms(200)
            continue

        print("Enhed registreret")
        set_led(0, 0, 255)   # Blåt = behandler

        # Hent engangskode fra server (bruger fast user_id for nu)
        user_id = "mads"
        nonce = get_nonce(user_id)
        if not nonce:
            print("Ingen nonce fra server - afviser (default deny)")
            deny()
            set_led(0, 0, 50)
            continue

        print(f"Nonce modtaget: {nonce}")

        # TODO: Send nonce til telefon via NFC og modtag signatur
        # Dette kræver PN532 - RC522 understøtter ikke tovejskommunikation
        # Midlertidig test: simuler godkendt adgang
        print("NFC tovejskommunikation kræver PN532 - simulerer adgang til test")
        unlock()

        set_led(0, 0, 50)
        time.sleep(1)

main()
