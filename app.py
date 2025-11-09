from flask import Flask, request, render_template, send_from_directory, redirect, flash, url_for
from flask_mail import Mail, Message
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import scrypt
import os

app = Flask(__name__)


# Email Configuration
app.config['MAIL_SERVER'] = 'smtp.gmail.com'  
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'abhishektiwary528@gmail.com'  
app.config['MAIL_PASSWORD'] = 'lduk cmaz vmbq wsdk'  
app.config['MAIL_DEFAULT_SENDER'] = 'abhishektiwary528@gmail.com'

mail = Mail(app)


app.secret_key = os.urandom(24)


UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
ENCRYPTED_FOLDER = os.path.join(os.getcwd(), 'encrypted')
DECRYPTED_FOLDER = os.path.join(os.getcwd(), 'decrypted')


os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)
os.makedirs(DECRYPTED_FOLDER, exist_ok=True)


def derive_key(password: str, salt: bytes):
    return scrypt(password.encode(), salt, 32, N=2**14, r=8, p=1)


def encrypt_file(file_path: str, password: str):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_CBC)
    
    with open(file_path, 'rb') as f:
        file_data = f.read()

    encrypted_data = cipher.encrypt(pad(file_data, AES.block_size))

    
    encrypted_filename = f"encrypted_{os.path.basename(file_path)}"
    encrypted_file_path = os.path.join(ENCRYPTED_FOLDER, encrypted_filename)
    
    with open(encrypted_file_path, 'wb') as f:
        f.write(salt + cipher.iv + encrypted_data)

    return encrypted_file_path


def decrypt_file(file_path: str, password: str):
    try:
        with open(file_path, 'rb') as f:
            file_data = f.read()
        
        salt = file_data[:16]
        iv = file_data[16:32]
        encrypted_data = file_data[32:]

        key = derive_key(password, salt)
        cipher = AES.new(key, AES.MODE_CBC, iv)

        decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)

       
        decrypted_filename = f"decrypted_{os.path.basename(file_path)}"
        decrypted_file_path = os.path.join(DECRYPTED_FOLDER, decrypted_filename)

        with open(decrypted_file_path, 'wb') as f:
            f.write(decrypted_data)

        return decrypted_file_path
    except (ValueError, KeyError) as e:  
        return None 

# @app.route('/')
# def index():
#     return render_template('index.html')

@app.route('/')
def index():
    # List files from encrypted and decrypted folders
    encrypted_files = os.listdir(ENCRYPTED_FOLDER)
    decrypted_files = os.listdir(DECRYPTED_FOLDER)

    return render_template('index.html', encrypted_files=encrypted_files, decrypted_files=decrypted_files)

@app.route('/upload', methods=['POST'])
def upload_file():
    password = request.form.get('password')
    if 'file' not in request.files or not password:
        return redirect(request.url)
    
    file = request.files['file']
    if file.filename == '':
        return redirect(request.url)
    
    if file:
        filename = file.filename
        file_path = os.path.join(UPLOAD_FOLDER, filename)
        file.save(file_path)
        
        encrypted_file_path = encrypt_file(file_path, password)
        
        return f'File encrypted and saved as <a href="/download/{os.path.basename(encrypted_file_path)}">{os.path.basename(encrypted_file_path)}</a>'

@app.route('/download/<filename>', methods=['GET'])
def download_file(filename):
    file_path = os.path.join(ENCRYPTED_FOLDER, filename)
    if os.path.exists(file_path):
        response = send_from_directory(ENCRYPTED_FOLDER, filename)
        response.headers['Content-Disposition'] = f'attachment; filename={filename}'
        response.cache_control.no_cache = True
        response.cache_control.no_store = True
        response.cache_control.must_revalidate = True
        return response
    return 'File not found', 404

@app.route('/decrypt', methods=['POST'])
def decrypt_file_route():
    password = request.form.get('password')
    if 'file' not in request.files or not password:
        return redirect(request.url)
    
    file = request.files['file']
    if file.filename == '':
        return redirect(request.url)
    
    if file:
        filename = file.filename
        file_path = os.path.join(ENCRYPTED_FOLDER, filename)
        file.save(file_path)
        
        decrypted_file_path = decrypt_file(file_path, password)
        
        if decrypted_file_path:
            return f'File decrypted and saved as <a href="/decrypted/{os.path.basename(decrypted_file_path)}">{os.path.basename(decrypted_file_path)}</a>'
        else:
            flash('Wrong password, decryption failed. Please try again.', 'danger')
            return redirect(url_for('index'))

@app.route('/decrypted/<filename>', methods=['GET'])
def download_decrypted_file(filename):
    file_path = os.path.join(DECRYPTED_FOLDER, filename)
    if os.path.exists(file_path):
        return send_from_directory(DECRYPTED_FOLDER, filename)
    return 'File not found', 404

# Email sending feature
@app.route('/send_email', methods=['POST'])
def send_email():
    recipient_email = request.form.get('email')
    file_type = request.form.get('file_type')
    filename = request.form.get('filename')

    folder = ENCRYPTED_FOLDER if file_type == 'encrypted' else DECRYPTED_FOLDER
    file_path = os.path.join(folder, filename)

    if not os.path.exists(file_path):
        flash('File not found!', 'danger')
        return redirect(url_for('index'))

    try:
        msg = Message("Your Requested File", recipients=[recipient_email])
        msg.body = "Attached is your requested file."
        with open(file_path, "rb") as f:
            msg.attach(filename, "application/octet-stream", f.read())

        mail.send(msg)
        flash('Email sent successfully!', 'success')
    except Exception as e:
        flash(f'Error sending email: {str(e)}', 'danger')

    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
