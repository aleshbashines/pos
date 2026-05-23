import datetime
import re
import jwt
from flask import Flask, request, jsonify, render_template
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash
from security import SecurityEngine

app = Flask(__name__)

# System Configurations
app.config['SECRET_KEY'] = 'SUPER_SECRET_SIGNING_PHRASE_DO_NOT_LEAK'
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = 'your_secure_password'
app.config['MYSQL_DB'] = 'secure_sales_db'

db = MySQL(app)
crypto = SecurityEngine(master_key="EnterpriseCryptoMasterKeyPassphrase")

# RBAC Authority Authorization Guard Matrix
def require_role(allowed_roles):
    def decorator(f):
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get('Authorization')
            if not auth_header or not auth_header.startswith('Bearer '):
                return jsonify({"error": "Missing or malformed Authorization header token"}), 401
            
            token = auth_header.split(" ")[1]
            try:
                payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
                request.user_context = payload  # Injection of clean user properties context
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Session validation expired"}), 401
            except jwt.InvalidTokenError:
                return jsonify({"error": "Malicious or invalid session vector token"}), 401
            
            if payload['role'] not in allowed_roles:
                return jsonify({"error": "Access Denied: Insufficient security clearances"}), 403
            
            return f(*args, **kwargs)
        wrapper.__name__ = f.__name__
        return wrapper
    return decorator

# Input Validation Helper Utility
def validate_string(input_str, regex_pattern):
    if not input_str or not re.match(regex_pattern, str(input_str)):
        return False
    return True

# --- API CORE ROUTING ENDPOINTS ---

@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')
    role = data.get('role', 'Salesperson')

    if not validate_string(username, r'^[a-zA-Z0-9_]{4,20}$'):
        return jsonify({"error": "Username must be alphanumeric and between 4-20 characters"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password length criteria not met (min 8 characters)"}), 400

    salt = base64.b64encode(os.urandom(16)).decode('utf-8')
    hashed_password = generate_password_hash(password + salt, method='pbkdf2:sha256')

    cursor = db.connection.cursor()
    try:
        cursor.execute("INSERT INTO users(username, password_hash, salt, role) VALUES (%s, %s, %s, %s)",
                       (username, hashed_password, salt, role))
        db.connection.commit()
        return jsonify({"message": "User entity context deployed successfully."}), 201
    except Exception as e:
        return jsonify({"error": "User context generation conflict or DB execution fault"}), 409
    finally:
        cursor.close()

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')

    cursor = db.connection.cursor()
    cursor.execute("SELECT id, password_hash, salt, role FROM users WHERE username = %s AND is_active = 1", (username,))
    user = cursor.fetchone()
    cursor.close()

    if user and check_password_hash(user[1], password + user[2]):
        token = jwt.encode({
            'user_id': user[0],
            'username': username,
            'role': user[3],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=8)
        }, app.config['SECRET_KEY'], algorithm="HS256")
        
        return jsonify({
            "token": token,
            "role": user[3],
            "redirect_target": f"/dashboard/{user[3].lower()}"
        }), 200

    return jsonify({"error": "Security failure: Invalid identifier credentials matched"}), 401

@app.route('/api/customers', methods=['POST'])
@require_role(['Admin', 'Manager', 'Salesperson'])
def add_customer():
    data = request.get_json()
    first_name = data.get('first_name', '')
    last_name = data.get('last_name', '')
    email = data.get('email', '')
    phone = data.get('phone', '')

    # Regex validation arrays to prevent processing malicious scripts (XSS/SQLi injection points)
    if not validate_string(email, r'^[\w\.-]+@[\w\.-]+\.\w+$') or not validate_string(phone, r'^\+?[0-9]{7,15}$'):
        return jsonify({"error": "Supplied metadata format is invalid"}), 400

    # Cryptographic Processing before hitting persistence layer
    enc_first = crypto.encrypt_data(first_name)
    enc_last = crypto.encrypt_data(last_name)
    enc_email = crypto.encrypt_data(email) # Index/Unique checks must map matching algorithms if searching
    enc_phone = crypto.encrypt_data(phone)

    cursor = db.connection.cursor()
    try:
        cursor.execute("INSERT INTO customers(first_name, last_name, email, phone, added_by) VALUES (%s, %s, %s, %s, %s)",
                       (enc_first, enc_last, enc_email, enc_phone, request.user_context['user_id']))
        db.connection.commit()
        return jsonify({"message": "Customer record created securely at-rest"}), 201
    except Exception as e:
        return jsonify({"error": "Database constraint system check failure"}), 400
    finally:
        cursor.close()

@app.route('/api/customers', methods=['GET'])
@require_role(['Admin', 'Manager', 'Salesperson'])
def get_customers():
    cursor = db.connection.cursor()
    cursor.execute("SELECT id, first_name, last_name, email, phone FROM customers")
    encrypted_rows = cursor.fetchall()
    cursor.close()

    decrypted_list = []
    for row in encrypted_rows:
        decrypted_list.append({
            "id": row[0],
            "first_name": crypto.decrypt_data(row[1]),
            "last_name": crypto.decrypt_data(row[2]),
            "email": crypto.decrypt_data(row[3]),
            "phone": crypto.decrypt_data(row[4])
        })
    return jsonify(decrypted_list), 200

@app.route('/api/sales', methods=['POST'])
@require_role(['Admin', 'Salesperson'])
def process_sale():
    data = request.get_json()
    customer_id = data.get('customer_id')
    items = data.get('items', []) # Struct array layout expectation: [{"product_id": 1, "qty": 2}]
    
    if not items:
        return jsonify({"error": "Transaction batch generation request is empty"}), 400

    cursor = db.connection.cursor()
    try:
        # Atomic transactional execution lifecycle wrapper
        cursor.execute("START TRANSACTION;")
        
        total_invoice_amount = 0
        validated_items = []
        
        for item in items:
            p_id = item['product_id']
            req_qty = int(item['qty'])
            
            # Parametrization prevents exploitation during transactional scanning loops
            cursor.execute("SELECT price, stock_qty FROM products WHERE id = %s FOR UPDATE;", (p_id,))
            prod = cursor.fetchone()
            if not prod or prod[1] < req_qty:
                cursor.execute("ROLLBACK;")
                return jsonify({"error": f"Inventory bounds depletion error for ID: {p_id}"}), 400
            
            unit_price = prod[0]
            total_invoice_amount += unit_price * req_qty
            validated_items.append((p_id, req_qty, unit_price))

        invoice_no = f"INV-{int(datetime.datetime.utcnow().timestamp())}"
        cursor.execute("INSERT INTO sales(invoice_no, customer_id, user_id, total_amount) VALUES (%s, %s, %s, %s)",
                       (invoice_no, customer_id, request.user_context['user_id'], total_invoice_amount))
        sale_id = cursor.lastrowid

        for v_item in validated_items:
            cursor.execute("INSERT INTO sales_items(sale_id, product_id, quantity, unit_price) VALUES (%s, %s, %s, %s)",
                           (sale_id, v_item[0], v_item[1], v_item[2]))
            cursor.execute("UPDATE products SET stock_qty = stock_qty - %s WHERE id = %s", (v_item[1], v_item[0]))

        cursor.execute("COMMIT;")
        return jsonify({"message": "Sale transaction written, signed, and saved.", "invoice": invoice_no}), 201
    except Exception as e:
        cursor.execute("ROLLBACK;")
        return jsonify({"error": f"Internal execution crash during transaction rollback state: {str(e)}"}), 500
    finally:
        cursor.close()

if __name__ == '__main__':
    app.run(ssl_context='adhoc', port=5000, debug=True) # Enforcement of HTTPS layer profiles