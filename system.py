import os
import time
import csv
import hashlib
from datetime import datetime

import RPi.GPIO as GPIO
from mfrc522 import MFRC522
from RPLCD.i2c import CharLCD
import mysql.connector

from secure import (
    generate_keys_for_user,
    load_private_key_for_user,
    sign_data,
    verify_signature,
    public_key_to_pem,
)

from cryptography.hazmat.primitives import serialization  

# Database
DB_CONFIG = {
    "host": "localhost",
    "user": "iot",
    "password": "jayla_db",
    "database": "security_system"
}

ADMIN_PIN = "363636"

GPIO.setmode(GPIO.BCM)
GPIO.setwarnings(False)
reader = MFRC522()
lcd = CharLCD('PCF8574', 0x27)

RELAY_PIN = 17
ROW_PINS = [5, 6, 13, 19]
COL_PINS = [12, 16, 20, 21]

KEYPAD = [
    ['1', '2', '3', 'A'],
    ['4', '5', '6', 'B'],
    ['7', '8', '9', 'C'],
    ['*', '0', '#', 'D']
]

GPIO.setup(RELAY_PIN, GPIO.OUT)
GPIO.output(RELAY_PIN, GPIO.LOW)
for row in ROW_PINS:
    GPIO.setup(row, GPIO.OUT)
    GPIO.output(row, GPIO.LOW)
for col in COL_PINS:
    GPIO.setup(col, GPIO.IN, pull_up_down=GPIO.PUD_DOWN)

def lcd_show(line1="", line2=""):
    lcd.clear()
    lcd.write_string(line1[:16])
    lcd.crlf()
    lcd.write_string(line2[:16])

last_key_time = 0
last_key_pressed = None

def read_keypad():
    global last_key_time, last_key_pressed
    try:
        for row_index, row_pin in enumerate(ROW_PINS):
            GPIO.output(row_pin, GPIO.HIGH)
            time.sleep(0.001)
            for col_index, col_pin in enumerate(COL_PINS):
                if GPIO.input(col_pin) == GPIO.HIGH:
                    key = KEYPAD[row_index][col_index]
                    now = time.time()
                    if key == last_key_pressed and now - last_key_time < 0.4:
                        GPIO.output(row_pin, GPIO.LOW)
                        return None
                    while GPIO.input(col_pin) == GPIO.HIGH:
                        time.sleep(0.01)
                    last_key_pressed = key
                    last_key_time = now
                    GPIO.output(row_pin, GPIO.LOW)
                    return key
            GPIO.output(row_pin, GPIO.LOW)
        return None
    except KeyboardInterrupt:
        raise

def input_pin(prompt="PIN:"):
    lcd_show(prompt, "")
    pin = []
    while True:
        key = read_keypad()
        if key:
            if key == 'C':
                pin.clear()
                lcd_show(prompt, "")
            elif key == 'D':
                if len(pin) == 6:
                    return ''.join(pin)
                else:
                    lcd_show("PIN < 6 digit!", "")
                    time.sleep(2)
                    lcd_show(prompt, "")
                    pin.clear()
            elif key.isdigit() and len(pin) < 6:
                pin.append(key)
                lcd_show(prompt, '*' * len(pin))
        time.sleep(0.05)

def baca_uid():
    try:
        while True:
            status, _ = reader.MFRC522_Request(reader.PICC_REQIDL)
            if status == reader.MI_OK:
                status, uid = reader.MFRC522_Anticoll()
                if status == reader.MI_OK:
                    return ''.join(str(x) for x in uid)
            time.sleep(0.1)
    except KeyboardInterrupt:
        raise

# Log CSV
def log_history(uid, status_uid, status_pin):
    os.makedirs("log", exist_ok=True)
    log_file = "log/log_history.csv"
    new_entry = [datetime.now().strftime("%Y-%m-%d %H:%M:%S"), uid, status_uid, status_pin]

    header = ["DateTime", "UID", "UID_Status", "PIN_Status"]
    write_header = not os.path.exists(log_file)

    with open(log_file, "a", newline='') as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(header)
        writer.writerow(new_entry)

def connect_db():
    return mysql.connector.connect(**DB_CONFIG)

def cek_user(cursor, hash_uid):
    cursor.execute("SELECT public_key, signature FROM iot WHERE hash_uid = %s", (hash_uid,))
    return cursor.fetchone()

def simpan_user(cursor, hash_uid, encrypted_hash, public_key, signature):
    cursor.execute("""
        INSERT INTO iot (hash_uid, encrypted_hash, public_key, signature, created_at)
        VALUES (%s, %s, %s, %s, %s)
    """, (hash_uid, encrypted_hash, public_key, signature, datetime.now()))

def update_last_login(cursor, hash_uid):
    cursor.execute("UPDATE iot SET last_login = %s WHERE hash_uid = %s", (datetime.now(), hash_uid))

# Hashing
def hash_then_encrypt(uid, pin):
    sha = hashlib.sha256()
    sha.update(f"{uid}:{pin}".encode())
    return sha.digest()

# Relay - Selenoid
def buka_pintu():
    print("Membuka Pintu")
    GPIO.output(RELAY_PIN, GPIO.HIGH)
    time.sleep(5)
    GPIO.output(RELAY_PIN, GPIO.LOW)
    print("Pintu ditutup")

# Login
def login():
    db = connect_db()
    cursor = db.cursor()

    lcd_show("Tempelkan", "Kartu RFID...")
    uid = baca_uid()
    hash_uid = hashlib.sha256(uid.encode()).hexdigest()

    row = cek_user(cursor, hash_uid)
    if not row:
        lcd_show("User tidak", "terdaftar!")
        log_history(uid, "Gagal", "Gagal")
        db.close()
        print("UID tidak terdaftar")
        time.sleep(2)
        return

    public_key, signature = row
    attempts = 0
    while attempts < 3:
        pin = input_pin("PIN:")
        print(f"Percobaan ke-{attempts+1}")
        data = hash_then_encrypt(uid, pin)

        if verify_signature(public_key, data, signature):
            lcd_show("Auth Berhasil", "Pintu Terbuka")
            buka_pintu()
            update_last_login(cursor, hash_uid)
            db.commit()
            log_history(uid, "Berhasil", "Berhasil")
            print("Login berhasil")
            db.close()
            time.sleep(2)
            return
        else:
            lcd_show("PIN Salah!", f"Coba Lagi ({2 - attempts})")
            print("Signature tidak valid.")x
            log_history(uid, "Berhasil", "Gagal")
            attempts += 1
            time.sleep(2)

    lcd_show("Login Gagal", "Kembali ke Menu")
    time.sleep(2)
    db.close()

# Register
def register():
    lcd_show("PIN Admin?", "")
    if input_pin("PIN Admin:") != ADMIN_PIN:
        lcd_show("PIN Admin Salah", "Kembali ke menu")
        time.sleep(2)
        return

    db = connect_db()
    cursor = db.cursor()

    lcd_show("Tempelkan", "Kartu RFID...")
    uid = baca_uid()
    hash_uid = hashlib.sha256(uid.encode()).hexdigest()

    if cek_user(cursor, hash_uid):
        lcd_show("User sudah ada", "")
        db.close()
        time.sleep(2)
        return

    pin = input_pin("PIN Baru:")
    data = hash_then_encrypt(uid, pin)

    private_key = generate_keys_for_user(uid)
    public_key = public_key_to_pem(private_key.public_key())
    signature = sign_data(private_key, data)

    simpan_user(cursor, hash_uid, data.hex(), public_key, signature)
    db.commit()
    db.close()

    lcd_show("Registrasi", "Berhasil!")
    print("User baru disimpan.")
    print("PRIVATE KEY:")
    print(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode())

    time.sleep(2)

# Menu 
def menu_utama():
    while True:
        lcd_show("A=Login", "B=Register")
        key = None
        while key not in ['A', 'B']:
            try:
                key = read_keypad()
                time.sleep(0.1)  
            except KeyboardInterrupt:
                raise  

        if key == 'A':
            login()
        elif key == 'B':
            register()

#  Main 
if __name__ == "__main__":
    try:
        menu_utama()
    except KeyboardInterrupt:
        print("Program dihentikan oleh user.")
    finally:
        GPIO.cleanup()
        lcd.clear()





