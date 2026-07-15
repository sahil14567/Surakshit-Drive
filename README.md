🔐 Surakshit Drive – Secure File Vault System 📌 Overview

Surakshit Drive is a secure file storage and sharing platform that combines face authentication, voice-based passphrase verification, and AES-256 encryption to protect user files from unauthorized access.

Unlike traditional cloud storage systems, files are encrypted before storage and can only be decrypted using the correct voice passphrase provided by the user.

🚀 Key Features 👤 User Authentication User Registration & Login Passwords securely hashed using bcrypt Session-based authentication 😊 Face Verification Face capture during registration Face descriptor stored securely Login requires face verification Only the registered face can access the dashboard 🎤 Voice-Based Security User speaks a passphrase during file upload Voice converted to text using Web Speech API Same passphrase required during download 🔒 File Encryption AES-256-CBC encryption PBKDF2 key derivation Files stored only in encrypted format 📁 Secure File Management Upload encrypted files Download files after verification Delete files securely 🔗 Secure File Sharing Generate unique share links Time-limited link expiry (5, 10, or 60 minutes) Voice passphrase required for access 🏗️ System Workflow

User Registration User enters: Name Email Password Face image is captured System: Hashes password using bcrypt Stores user details in Firebase Firestore Saves face descriptor for future verification
User Login User enters email and password Password is verified User is redirected to Face Authentication page Face descriptor is compared with the registered face Access granted only if face matches
File Upload User selects a file User speaks a passphrase System: Converts voice to text Generates encryption key using PBKDF2 Encrypts file using AES-256-CBC Encrypted file is stored
File Download User clicks Download System activates microphone User speaks passphrase System: Converts speech to text Validates passphrase Decrypts file File downloads successfully
Secure Sharing User clicks Share System generates: Unique token Expiry timestamp Share link created: http://localhost:3000/share/ Recipient: Opens link Speaks passphrase Downloads file if passphrase is correct 🔐 Security Layers Layer 1 – Password Authentication bcrypt password hashing Session management Layer 2 – Face Verification Face recognition using face-api.js Descriptor-based matching Layer 3 – Voice Passphrase Speech-to-text verification Required for file access Layer 4 – Encryption AES-256-CBC PBKDF2 key derivation Random Salt + IV Layer 5 – Secure Sharing Tokenized links Expiry-based access control 🛠️ Tech Stack Frontend HTML5 CSS3 JavaScript APIs Used Web Speech API MediaDevices API face-api.js Backend Node.js Express.js Packages express express-session bcryptjs multer crypto body-parser Database Firebase Firestore
Stores:

User information File metadata Share tokens Face descriptors Encryption AES-256-CBC PBKDF2 SHA-256
