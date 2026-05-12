# Command-Line Password Manager

A secure command-line password manager that stores encrypted passwords with a master password using industry-standard encryption.

## Features

- **Secure Encryption**: Uses AES-256 encryption via the cryptography library
- **Master Password**: Single master password protects all stored credentials
- **Password Generation**: Built-in secure random password generator
- **CLI Interface**: Easy-to-use command-line interface with colored output
- **SQLite Storage**: Local database storage for passwords
- **PBKDF2 Key Derivation**: Strong key derivation from master password

## Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd password-manager
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Initialize the Password Manager
```bash
python password_manager.py init
```
This will prompt you to create a master password that will be used to encrypt all your stored passwords.

### Add a Password
```bash
# Interactive mode
python password_manager.py add

# With parameters
python password_manager.py add --site "github.com" --username "myemail@example.com"

# Generate a random password
python password_manager.py add --site "netflix.com" --username "user@example.com" --generate
```

### Retrieve a Password
```bash
python password_manager.py get
```

### List All Stored Passwords
```bash
python password_manager.py list
```
This shows all entries without revealing the actual passwords.

### Delete a Password
```bash
python password_manager.py delete
```

### Generate a Random Password
```bash
# Default 16 characters
python password_manager.py generate

# Custom length
python password_manager.py generate --length 20
```

## Security Features

- **AES-256 Encryption**: All passwords are encrypted using Fernet (AES-256 in CBC mode)
- **PBKDF2 Key Derivation**: Master password is stretched using PBKDF2 with 100,000 iterations
- **Salt Generation**: Unique salt is generated for each installation
- **Secure Random Generation**: Passwords are generated using cryptographically secure random number generation
- **Local Storage**: All data is stored locally on your machine

## File Structure

```
password-manager/
├── password_manager.py    # Main application
├── requirements.txt       # Python dependencies
├── README.md             # This file
├── passwords.db          # SQLite database (created automatically)
└── salt.key              # Encryption salt (created automatically)
```

## Dependencies

- `cryptography>=41.0.0` - For encryption and key derivation
- `click>=8.0.0` - For command-line interface
- `colorama>=0.4.6` - For colored terminal output

## Security Notes

1. **Master Password**: Choose a strong master password. It's the only thing protecting your data.
2. **Backup**: Regularly backup your `passwords.db` and `salt.key` files.
3. **Local Storage**: This manager stores data locally. Ensure your machine is secure.
4. **No Cloud Sync**: This tool doesn't sync to cloud services for security reasons.

## Examples

### Adding a password with auto-generation:
```bash
$ python password_manager.py add --site "example.com" --username "user@example.com" --generate
Generated password: Kj8#mN2$pQ9@xR7&wL4
✓ Password saved successfully for example.com
```

### Listing passwords:
```bash
$ python password_manager.py list

Stored Passwords:
------------------------------------------------------------
1. github.com (myemail@example.com) - 2024-01-15 10:30:45
2. netflix.com (user@example.com) - 2024-01-15 10:32:12
------------------------------------------------------------
Total: 2 entries
```

### Retrieving a password:
```bash
$ python password_manager.py get --site "github.com" --username "myemail@example.com"
Enter master password: ****
Password for github.com (myemail@example.com): MySecurePassword123!
```

## License

MIT License - feel free to use and modify for personal use.

## Contributing

Contributions are welcome! Please ensure any changes maintain the security standards of the application.
