#!/usr/bin/env python3
"""
Command-Line Password Manager
A secure password manager that stores encrypted passwords with a master password.
"""

import os
import sys
import sqlite3
import secrets
import string
import getpass
from pathlib import Path
from typing import Optional, List, Dict
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import click
from colorama import init, Fore, Style

# Initialize colorama for cross-platform colored output
init()

class PasswordManager:
    """Main password manager class handling encryption and storage."""
    
    def __init__(self, db_path: str = "passwords.db"):
        self.db_path = db_path
        self.fernet: Optional[Fernet] = None
        self._init_database()
    
    def _init_database(self):
        """Initialize SQLite database for password storage."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_password TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def _derive_key(self, master_password: str, salt: bytes) -> bytes:
        """Derive encryption key from master password using PBKDF2."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
        return key
    
    def authenticate(self, master_password: str) -> bool:
        """Authenticate with master password and set up encryption."""
        salt_file = Path("salt.key")
        
        if salt_file.exists():
            salt = salt_file.read_bytes()
        else:
            # Create new salt for first-time setup
            salt = os.urandom(16)
            salt_file.write_bytes(salt)
        
        try:
            key = self._derive_key(master_password, salt)
            self.fernet = Fernet(key)
            return True
        except Exception:
            return False
    
    def add_password(self, site: str, username: str, password: str) -> bool:
        """Add a new password entry."""
        if not self.fernet:
            return False
        
        try:
            encrypted_password = self.fernet.encrypt(password.encode()).decode()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute(
                "INSERT INTO passwords (site, username, encrypted_password) VALUES (?, ?, ?)",
                (site, username, encrypted_password)
            )
            
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"{Fore.RED}Error adding password: {e}{Style.RESET_ALL}")
            return False
    
    def get_password(self, site: str, username: str) -> Optional[str]:
        """Retrieve and decrypt a password."""
        if not self.fernet:
            return None
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute(
                "SELECT encrypted_password FROM passwords WHERE site = ? AND username = ?",
                (site, username)
            )
            result = cursor.fetchone()
            conn.close()
            
            if result:
                encrypted_password = result[0]
                decrypted_password = self.fernet.decrypt(encrypted_password.encode()).decode()
                return decrypted_password
            return None
        except Exception as e:
            print(f"{Fore.RED}Error retrieving password: {e}{Style.RESET_ALL}")
            return None
    
    def list_passwords(self) -> List[Dict[str, str]]:
        """List all stored passwords without revealing them."""
        if not self.fernet:
            return []
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute(
                "SELECT site, username, created_at FROM passwords ORDER BY created_at DESC"
            )
            results = cursor.fetchall()
            conn.close()
            
            return [
                {
                    "site": row[0],
                    "username": row[1],
                    "created_at": row[2]
                }
                for row in results
            ]
        except Exception as e:
            print(f"{Fore.RED}Error listing passwords: {e}{Style.RESET_ALL}")
            return []
    
    def delete_password(self, site: str, username: str) -> bool:
        """Delete a password entry."""
        if not self.fernet:
            return False
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute(
                "DELETE FROM passwords WHERE site = ? AND username = ?",
                (site, username)
            )
            
            conn.commit()
            deleted = cursor.rowcount > 0
            conn.close()
            return deleted
        except Exception as e:
            print(f"{Fore.RED}Error deleting password: {e}{Style.RESET_ALL}")
            return False

def generate_password(length: int = 16) -> str:
    """Generate a secure random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
    return ''.join(secrets.choice(alphabet) for _ in range(length))

@click.group()
@click.pass_context
def cli(ctx):
    """Command-Line Password Manager - Secure password storage with encryption."""
    ctx.ensure_object(dict)

@cli.command()
@click.pass_context
def init(ctx):
    """Initialize the password manager with a master password."""
    print(f"{Fore.CYAN}Initializing Password Manager...{Style.RESET_ALL}")
    
    while True:
        master_password = getpass.getpass(f"{Fore.YELLOW}Enter master password: {Style.RESET_ALL}")
        confirm_password = getpass.getpass(f"{Fore.YELLOW}Confirm master password: {Style.RESET_ALL}")
        
        if master_password == confirm_password:
            if len(master_password) < 8:
                print(f"{Fore.RED}Master password must be at least 8 characters long.{Style.RESET_ALL}")
                continue
            
            pm = PasswordManager()
            if pm.authenticate(master_password):
                print(f"{Fore.GREEN}✓ Password manager initialized successfully!{Style.RESET_ALL}")
                ctx.obj['pm'] = pm
                break
            else:
                print(f"{Fore.RED}✗ Failed to initialize password manager.{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}Passwords do not match. Please try again.{Style.RESET_ALL}")

@cli.command()
@click.option('--site', prompt='Site/App name', help='Website or application name')
@click.option('--username', prompt='Username/Email', help='Username or email for the account')
@click.option('--password', help='Password (will generate if not provided)')
@click.option('--generate', '-g', is_flag=True, help='Generate a random password')
@click.pass_context
def add(ctx, site, username, password, generate):
    """Add a new password entry."""
    if not ctx.obj.get('pm'):
        master_password = getpass.getpass(f"{Fore.YELLOW}Enter master password: {Style.RESET_ALL}")
        pm = PasswordManager()
        if not pm.authenticate(master_password):
            print(f"{Fore.RED}Authentication failed.{Style.RESET_ALL}")
            return
        ctx.obj['pm'] = pm
    
    pm = ctx.obj['pm']
    
    if generate or not password:
        password = generate_password()
        print(f"{Fore.GREEN}Generated password: {password}{Style.RESET_ALL}")
    
    if pm.add_password(site, username, password):
        print(f"{Fore.GREEN}✓ Password saved successfully for {site}{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}✗ Failed to save password.{Style.RESET_ALL}")

@cli.command()
@click.option('--site', prompt='Site/App name', help='Website or application name')
@click.option('--username', prompt='Username/Email', help='Username or email for the account')
@click.pass_context
def get(ctx, site, username):
    """Retrieve a password."""
    if not ctx.obj.get('pm'):
        master_password = getpass.getpass(f"{Fore.YELLOW}Enter master password: {Style.RESET_ALL}")
        pm = PasswordManager()
        if not pm.authenticate(master_password):
            print(f"{Fore.RED}Authentication failed.{Style.RESET_ALL}")
            return
        ctx.obj['pm'] = pm
    
    pm = ctx.obj['pm']
    password = pm.get_password(site, username)
    
    if password:
        print(f"{Fore.GREEN}Password for {site} ({username}): {password}{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}No password found for {site} ({username}){Style.RESET_ALL}")

@cli.command()
@click.pass_context
def list(ctx):
    """List all stored passwords."""
    if not ctx.obj.get('pm'):
        master_password = getpass.getpass(f"{Fore.YELLOW}Enter master password: {Style.RESET_ALL}")
        pm = PasswordManager()
        if not pm.authenticate(master_password):
            print(f"{Fore.RED}Authentication failed.{Style.RESET_ALL}")
            return
        ctx.obj['pm'] = pm
    
    pm = ctx.obj['pm']
    passwords = pm.list_passwords()
    
    if passwords:
        print(f"\n{Fore.CYAN}Stored Passwords:{Style.RESET_ALL}")
        print("-" * 60)
        for i, pwd in enumerate(passwords, 1):
            print(f"{i}. {Fore.YELLOW}{pwd['site']}{Style.RESET_ALL} ({pwd['username']}) - {pwd['created_at']}")
        print("-" * 60)
        print(f"Total: {len(passwords)} entries")
    else:
        print(f"{Fore.YELLOW}No passwords stored yet.{Style.RESET_ALL}")

@cli.command()
@click.option('--site', prompt='Site/App name', help='Website or application name')
@click.option('--username', prompt='Username/Email', help='Username or email for the account')
@click.pass_context
def delete(ctx, site, username):
    """Delete a password entry."""
    if not ctx.obj.get('pm'):
        master_password = getpass.getpass(f"{Fore.YELLOW}Enter master password: {Style.RESET_ALL}")
        pm = PasswordManager()
        if not pm.authenticate(master_password):
            print(f"{Fore.RED}Authentication failed.{Style.RESET_ALL}")
            return
        ctx.obj['pm'] = pm
    
    pm = ctx.obj['pm']
    
    if pm.delete_password(site, username):
        print(f"{Fore.GREEN}✓ Password deleted successfully for {site}{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}✗ Failed to delete password or entry not found.{Style.RESET_ALL}")

@cli.command()
@click.option('--length', default=16, help='Password length (default: 16)')
def generate(length):
    """Generate a secure random password."""
    password = generate_password(length)
    print(f"{Fore.GREEN}Generated password: {password}{Style.RESET_ALL}")

if __name__ == '__main__':
    cli()
