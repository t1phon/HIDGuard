import keyboard
import time
import os
import wmi
import threading
from collections import deque
from winotify import Notification
from datetime import datetime

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "security_log.txt")

log_lock = threading.Lock()

MAX_KEYS_PER_SECOND = 50

SUSPICIOUS_COMBOS = [
    {'left windows', 'r'}
]

key_times = []

KEYSTROKE_WINDOW = 5

key_times_per_device = {}

device_ids = []

ABNORMAL_TYPING = 0.05

c = wmi.WMI()

def log_event(level, device_id, message):
    # Создаём папку, если её нет
    if not os.path.exists(LOG_DIR):
        os.makedirs(LOG_DIR)

    # Текущее время
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Формат строки
    log_line = f"[{timestamp}] [{level}] [{device_id}] {message}\n"

    # Потокобезопасная запись
    with log_lock:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(log_line)

def show_notification(title, message):
    toast = Notification(
        app_id="HIDGuard Monitor",
        title=title,
        msg=message,
        duration="short"
    )
    toast.show()
def block_keyboard_keys(device_id):
    for key in list("abcdefghijklmnopqrstuvwxyz0123456789"):
        keyboard.block_key(key)
    for key in ["ctrl", "alt", "shift", "win"]:
        keyboard.block_key(key)
    print("[INFO] Клавиатура временно заблокирована программно!")
    show_notification("INFO", "Клавиатура временно заблокирована программно!")
    log_event("INFO", device_id, "Клавиатура временно заблокирована программно!")
        
def check_badusb(event, device_id):
    
    current_time = time.time()
    
    if device_id not in key_times_per_device:
        key_times_per_device[device_id] = deque(maxlen=KEYSTROKE_WINDOW)
        
    buffer = key_times_per_device[device_id]
    buffer.append(current_time)
    
    if len(buffer) < KEYSTROKE_WINDOW:
        return
    attack = True
    
    for i in range(1, len(buffer)):
        interval = buffer[i] - buffer[i - 1]
        if interval > ABNORMAL_TYPING:
            attack = False
            break

    if attack:
        print(f"[WARNING] Обнаружена возможная BadUSB атака (интервалы ≤ {ABNORMAL_TYPING*1000:.0f} мс)")
        show_notification("[WARNING]", "Обнаружена возможная BadUSB атака")
        block_keyboard_keys(device_id)

    pressed_keys = set(k.name for k in keyboard._pressed_events.values())
    
    for combo in SUSPICIOUS_COMBOS:
        
        if combo.issubset(pressed_keys):
            print(f"[WARNING] Подозрительная комбинация: {combo}")
            show_notification("[WARNING]", "Подозрительная комбинация")
            block_keyboard_keys(device_id)
            
            
            
def update_device_list():
    
    global device_ids
    
    while True:
        
        try:
            
            c_thread = wmi.WMI()
            
            current_keyboards = [kb.DeviceID for kb in c_thread.Win32_Keyboard()]
            
            for kb_id in current_keyboards:
                
                if kb_id not in device_ids:
                    device_ids.append(kb_id)
                    print(f"[INFO] Добавлена новая клавиатура: {kb_id}")
                    show_notification("[INFO]", "Добавлена новая клавиатура")
                    log_event("INFO", kb_id, "Добавлена новая клавиатура")

            removed = [id_ for id_ in device_ids if id_ not in current_keyboards]
            
            for id_ in removed:
                device_ids.remove(id_)  
                print(f"[INFO] Клавиатура отключена: {id_}")
                show_notification("[INFO]", "Клавиатура отключена")
                log_event("INFO", id_, "Клавиатура отключена")

        except Exception as e:
            print(f"[ERROR] Ошибка при обновлении списка клавиатур: {e}")
            show_notification("[ERROR]", "Ошибка при обновлении списка клавиатур")
            log_event("INFO", e, "Ошибка при обновлении списка клавиатур")

        time.sleep(2)
                
def monitor_keyboards():
    print("[INFO] Запуск мониторинга клавиатур...")
    show_notification("[INFO]", "Запуск мониторинга клавиатур...")
    keyboard.hook(lambda event: [check_badusb(event, device_id) for device_id in device_ids])
    keyboard.wait()
    
    
if __name__ == "__main__":
    
    threading.Thread(target=update_device_list, daemon=True).start()

    monitor_keyboards()
