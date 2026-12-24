# 🛡️ SIEM Rule Tester Bot

ระบบทดสอบ SIEM Rules อัตโนมัติ พร้อม Dashboard สำหรับ Monitor สถานะการทดสอบแบบ Real-time

## Features

- **📊 Dashboard** — ภาพรวมสถิติการทดสอบทั้งหมด
- **🖥️ Live Monitor** — ติดตามผลการทดสอบแบบ Real-time พร้อม progress bar
- **📋 Rules Manager** — จัดการ 30 SIEM Rules เปิด/ปิดทีละ Rule หรือทั้งหมด
- **🎯 Target IPs** — กำหนด IP ปลายทางหลาย IP กำหนดจำนวนครั้งการทดสอบ timeout และ delay
- **⏰ Auto Schedule** — ตั้งเวลาทดสอบอัตโนมัติ (ทุกๆ N นาที, รายวัน, รายสัปดาห์)
- **📜 History** — ดูผลการทดสอบย้อนหลัง พร้อม session detail
- **🔔 Notifications** — แจ้งเตือนผ่าน Discord Webhook และ LINE Notify

## การติดตั้งและเริ่มใช้งาน

### Requirements
```
Python 3.8+
pip3 install flask flask-cors requests aiohttp
```

### เริ่มใช้งานผ่าน Docker (แนะนำ)
```bash
cd BotTestRlueSIEM
docker compose up -d --build
```

ดู Logs:
```bash
docker compose logs -f
```

หยุดการทำงาน:
```bash
docker compose down
```

### เริ่มใช้งานแบบ Local (Python)
```bash
cd BotTestRlueSIEM
./start.sh
# หรือ
python3 app.py
```

จากนั้นเปิด Browser ไปที่: **http://localhost** (พอร์ต 80)

## การตั้งค่า

### 1. เพิ่ม Target IPs
- ไปที่เมนู **Target IPs**
- ใส่ IP Address ทีละ IP หรือ Bulk Import
- กำหนดจำนวนครั้งการทดสอบต่อ Rule
- กด **Save Settings**

### 2. จัดการและปรับแต่งเงื่อนไข Rules
- ไปที่เมนู **SIEM Rules**
- **✏️ แก้ไขเงื่อนไข Rule**: กดปุ่ม `✏️ แก้ไข` บนการ์ด Rule เพื่อปรับแต่ง:
  - ชื่อ Rule, หมวดหมู่ (Category), Priority (P1/P2/P3)
  - Method / Protocol (SSH, HTTPS, HTTP, TCP, UDP, LDAP)
  - Port และ HTTP Path / Endpoint
  - **เงื่อนไขการตรวจจับ (Detection Condition)** และ **อุปกรณ์เป้าหมาย (Target Device)**
  - คำอธิบายการทำงาน (Description)
- **🎯 กำหนด IP แยก Rule**: กดปุ่ม `🎯 IP` เพื่อเลือก IP เฉพาะของ Rule นั้น
- **⚡ ทดสอบด่วน**: กดปุ่ม `⚡ Test` เพื่อทดสอบเฉพาะ Rule นั้นทันที
- **+ เพิ่ม Rule ใหม่**: กดปุ่ม `+ เพิ่ม Rule ใหม่` เพื่อสร้าง Rule ทดสอบขึ้นมาใหม่
- **🔄 Reset Rules**: กดปุ่ม `🔄 Reset 30 Default Rules` เพื่อคืนค่าเริ่มต้นจากระบบได้ตลอดเวลา

### 3. ตั้งค่า Notifications
- ไปที่เมนู **Settings**
- ใส่ Discord Webhook URL หรือ LINE Notify Token
- กด **Test** เพื่อทดสอบการแจ้งเตือน
- กด **Save All Settings**

### 4. ตั้งเวลาอัตโนมัติรอบ 3 เดือน & แจ้งเตือนล่วงหน้า (Auto Schedule & Pre-Test Alert)
- ไปที่เมนู **Auto Schedule**
- **🗓️ โหมดการตั้งเวลา**: เลือก `🗓️ ทดสอบทุกๆ 3 เดือน (Quarterly / ไตรมาส)` (หรือเลือกรายเดือน, รายสัปดาห์, รายวัน)
- **🔔 แจ้งเตือนล่วงหน้า (Pre-Test Alert)**: เปิด Toggle และเลือกระยะเวลาแจ้งเตือนล่วงหน้า เช่น:
  - 1 วันล่วงหน้า (24 ชม.)
  - 3 วันล่วงหน้า (72 ชม.)
  - 7 วันล่วงหน้า (1 สัปดาห์)
  - 1 ชม. หรือ 15 นาทีล่วงหน้า
- กด **`🔔 Test Pre-Alert`** เพื่อทดสอบส่งข้อความแจ้งเตือนล่วงหน้าเข้า Discord & LINE ทันที
- กด **`💾 Save Schedule`** เพื่อเริ่มการนับเวลาถอยหลังอัตโนมัติ

### 5. รันทดสอบ
- กด **▶ Run Tests** ที่มุมขวาบน
- ไปที่ **Monitor** เพื่อดูผลแบบ Real-time

## 30 SIEM Rules ที่ทดสอบ

| # | Rule | Category | Method | Priority |
|---|------|----------|--------|----------|
| 1 | SSH Login Failed | Authentication | SSH:22 | P1 |
| 2 | Root Lock Event | Authentication | SSH:22 | P1 |
| 3 | Vcenter Portal Login Event | Portal Login | HTTPS:443 | P2 |
| 4 | vCloud Detect Login Event | Portal Login | HTTPS:443 | P2 |
| 5 | Prism Central Login Event | Portal Login | HTTPS:9440 | P2 |
| 6 | Prism Element Login Event | Portal Login | HTTPS:9440 | P2 |
| 7 | Vcenter Login Event Blacklist | Blacklist | HTTPS:443 | P1 |
| 8 | Prism Bypass Terminal | Blacklist | HTTPS:9440 | P1 |
| 9 | Blacklist Private Detected | Blacklist | HTTP:80 | P1 |
| 10 | Detected Blacklist IP Connect to VPN | VPN | UDP:1194 | P1 |
| 11 | Monitor New/Delete User AD | Identity | LDAP:389 | P2 |
| 12 | Monitor Detect Alert Login (ISSE) | Authentication | SSH:22 | P2 |
| 13 | Monitor Detect Vrealize | Portal Login | HTTPS:443 | P2 |
| 14 | Auto Block IP Attack (WAF) | Auto Block | HTTPS:443 | P1 |
| 15 | Auto Block User Bypass Terminal VPN | VPN | UDP:1194 | P1 |
| 16 | Auto Block User use VPN MGMT | VPN | UDP:1194 | P1 |
| 17 | Auto Block IP Public access ISSE | Auto Block | HTTPS:443 | P1 |
| 18 | Alert Scan Port L2 v2 | Network Scan | TCP | P2 |
| 19 | Proxmox Portal Event | Portal Login | HTTPS:8006 | P2 |
| 20 | DDoS Fortigate | DDoS | HTTP:80 | P1 |
| 21 | Sophos VPN Login Failed | VPN | HTTPS:443 | P2 |
| 22 | OS Bruteforce Detection | Authentication | SSH:22 | P1 |
| 23 | Root Lock Detect in SIEM | Authentication | SSH:22 | P1 |
| 24 | Report Summary Root Lock | Report | HTTP:80 | P3 |
| 25 | Blacklist Private IP Detected Report | Report | HTTP:80 | P3 |
| 26 | Blacklist Public IP Detected Report (MGMT) | Report | HTTP:80 | P3 |
| 27 | Blacklist Public IP Detected Report (Customer) | Report | HTTP:80 | P3 |
| 28 | Report Monitor New User AD | Report | LDAP:389 | P3 |
| 29 | Monitor Detect Vrealize (Report) | Report | HTTPS:443 | P3 |
| 30 | Scan Port L2 v2 | Network Scan | TCP | P2 |

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | /api/rules | รายการ rules ทั้งหมด |
| GET/POST | /api/config | อ่าน/บันทึก config |
| POST | /api/test/start | เริ่มทดสอบ |
| POST | /api/test/stop | หยุดทดสอบ |
| GET | /api/test/status | สถานะการทดสอบ |
| GET | /api/results | ผลการทดสอบทั้งหมด |
| GET/POST | /api/schedule | ตั้งค่า schedule |
| POST | /api/notify/test | ทดสอบ notification |

## วิธีรับ LINE Notify Token
1. ไปที่ https://notify-bot.line.me/my/
2. Login ด้วย LINE account
3. คลิก "Generate token"
4. เลือก Group หรือ 1:1 ที่ต้องการรับแจ้งเตือน
5. Copy token มาใส่ใน Settings
