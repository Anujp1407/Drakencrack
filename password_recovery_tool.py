#!/usr/bin/env python3
# Document Password Recovery Tool
# A Python tool to test and recover forgotten passwords from various document types

import os
import sys
import time
import argparse
import itertools
import multiprocessing
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm

# Document handlers
import PyPDF2
from pptx import Presentation
from msoffcrypto import OfficeFile
from cryptography.hazmat.primitives import hashes
import io

class DocumentPasswordRecovery:
    """Main class for document password recovery"""
    
    def __init__(self, file_path, password_list=None, brute_force=False, 
                 min_length=1, max_length=8, charset=None, workers=None):
        """
        Initialize the password recovery tool
        
        Args:
            file_path (str): Path to the document file
            password_list (str, optional): Path to a text file with passwords to try
            brute_force (bool): Whether to use brute force approach
            min_length (int): Minimum password length for brute force
            max_length (int): Maximum password length for brute force
            charset (str): Character set to use for brute force
            workers (int): Number of worker processes/threads
        """
        self.file_path = file_path
        self.password_list = password_list
        self.brute_force = brute_force
        self.min_length = min_length
        self.max_length = max_length
        self.charset = charset or "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        self.workers = workers or multiprocessing.cpu_count()
        
        # Determine file type
        self.file_extension = os.path.splitext(file_path)[1].lower()
        
    def recover_password(self):
        """Main method to recover document password"""
        if not os.path.exists(self.file_path):
            print(f"Error: File '{self.file_path}' not found.")
            return False
            
        print(f"\n[+] Starting password recovery for: {os.path.basename(self.file_path)}")
        print(f"[+] File type: {self.file_extension}")
        
        # Check if the file is protected
        if not self._is_password_protected():
            print("[!] This document doesn't appear to be password protected.")
            return False
            
        # Try password list if provided
        if self.password_list:
            result = self._try_password_list()
            if result:
                return result
                
        # Try brute force if enabled
        if self.brute_force:
            result = self._try_brute_force()
            if result:
                return result
                
        print("\n[-] Password recovery failed. Could not find the correct password.")
        return False
        
    def _is_password_protected(self):
        """Check if the document is password protected"""
        try:
            if self.file_extension == '.pdf':
                reader = PyPDF2.PdfReader(self.file_path)
                return reader.is_encrypted
                
            elif self.file_extension in ['.docx', '.xlsx', '.pptx', '.doc', '.xls', '.ppt']:
                try:
                    if self.file_extension in ['.pptx']:
                        # Try to open the presentation
                        Presentation(self.file_path)
                        return False
                    else:
                        # For Office documents
                        file = OfficeFile(open(self.file_path, 'rb'))
                        # If we can call load_key without exception, it's not encrypted
                        file.load_key('')
                        return False
                except Exception:
                    return True
                    
            else:
                print(f"[!] Unsupported file type: {self.file_extension}")
                return False
                
        except Exception as e:
            print(f"[!] Error checking if file is password protected: {str(e)}")
            return False
            
    def _try_password(self, password):
        """Try a single password on the document"""
        try:
            if self.file_extension == '.pdf':
                reader = PyPDF2.PdfReader(self.file_path)
                if reader.decrypt(password) > 0:
                    return password
                    
            elif self.file_extension in ['.docx', '.xlsx', '.pptx', '.doc', '.xls', '.ppt']:
                file = OfficeFile(open(self.file_path, 'rb'))
                try:
                    file.load_key(password)
                    # If we get here, password worked
                    decrypted = io.BytesIO()
                    file.save(decrypted)
                    return password
                except Exception:
                    # Wrong password
                    pass
                    
            return None
            
        except Exception as e:
            # Skip any errors and continue
            return None
            
    def _try_password_list(self):
        """Try passwords from a list"""
        try:
            with open(self.password_list, 'r', encoding='utf-8', errors='ignore') as f:
                passwords = [line.strip() for line in f if line.strip()]
                
            print(f"\n[+] Testing {len(passwords)} passwords from list...")
            
            # Use ThreadPoolExecutor for parallel processing
            with ThreadPoolExecutor(max_workers=self.workers) as executor:
                futures = []
                for password in passwords:
                    futures.append(executor.submit(self._try_password, password))
                    
                # Use tqdm for progress bar
                for future in tqdm(as_completed(futures), total=len(futures), desc="Testing passwords"):
                    result = future.result()
                    if result:
                        print(f"\n[+] Password found: '{result}'")
                        return result
                        
            print("\n[-] No password found in the provided list.")
            return None
            
        except Exception as e:
            print(f"[!] Error processing password list: {str(e)}")
            return None
            
    def _try_brute_force(self):
        """Try brute force password recovery"""
        print(f"\n[+] Starting brute force (length {self.min_length}-{self.max_length})...")
        print(f"[+] Character set: {self.charset}")
        
        # Function to generate password batches
        def batch_generator(batch_size=10000):
            batch = []
            for length in range(self.min_length, self.max_length + 1):
                for combo in itertools.product(self.charset, repeat=length):
                    password = ''.join(combo)
                    batch.append(password)
                    if len(batch) >= batch_size:
                        yield batch
                        batch = []
            if batch:
                yield batch
                
        # Process a batch of passwords
        def process_batch(batch):
            for password in batch:
                result = self._try_password(password)
                if result:
                    return result
            return None
            
        total_combinations = 0
        for length in range(self.min_length, self.max_length + 1):
            total_combinations += len(self.charset) ** length
            
        print(f"[+] Total combinations to test: {total_combinations:,}")
        
        try:
            with ThreadPoolExecutor(max_workers=self.workers) as executor:
                futures = []
                batch_size = min(10000, max(1000, total_combinations // (self.workers * 10)))
                
                # Submit batches for processing
                for batch in batch_generator(batch_size):
                    futures.append(executor.submit(process_batch, batch))
                    
                # Process results with progress bar
                with tqdm(total=total_combinations, desc="Brute force progress") as pbar:
                    completed = 0
                    for future in as_completed(futures):
                        result = future.result()
                        completed += batch_size
                        pbar.update(min(batch_size, total_combinations - pbar.n))
                        
                        if result:
                            print(f"\n[+] Password found: '{result}'")
                            # Cancel all remaining futures
                            for f in futures:
                                f.cancel()
                            return result
                            
            print("\n[-] Brute force completed. No password found.")
            return None
            
        except KeyboardInterrupt:
            print("\n[!] Brute force interrupted by user.")
            return None
            
        except Exception as e:
            print(f"\n[!] Error during brute force: {str(e)}")
            return None


def main():
    """Main function to run the tool"""
    parser = argparse.ArgumentParser(description="Document Password Recovery Tool")
    parser.add_argument("file", help="Path to the document file")
    parser.add_argument("-w", "--wordlist", help="Path to password list file")
    parser.add_argument("-b", "--brute-force", action="store_true", help="Use brute force approach")
    parser.add_argument("-min", "--min-length", type=int, default=1, help="Minimum password length for brute force")
    parser.add_argument("-max", "--max-length", type=int, default=6, help="Maximum password length for brute force")
    parser.add_argument("-c", "--charset", default="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                        help="Character set for brute force")
    parser.add_argument("-t", "--threads", type=int, default=multiprocessing.cpu_count(),
                        help="Number of threads to use")
    
    args = parser.parse_args()
    
    # Validate input
    if not os.path.exists(args.file):
        print(f"Error: File '{args.file}' not found.")
        return 1
        
    if args.wordlist and not os.path.exists(args.wordlist):
        print(f"Error: Wordlist file '{args.wordlist}' not found.")
        return 1
        
    if not args.wordlist and not args.brute_force:
        print("Error: Either a wordlist (-w) or brute force (-b) method must be specified.")
        return 1
        
    # Print banner
    print("\n" + "=" * 60)
    print(f"Document Password Recovery Tool")
    print("=" * 60)
    
    # Create and run the recovery tool
    recovery = DocumentPasswordRecovery(
        file_path=args.file,
        password_list=args.wordlist,
        brute_force=args.brute_force,
        min_length=args.min_length,
        max_length=args.max_length,
        charset=args.charset,
        workers=args.threads
    )
    
    start_time = time.time()
    result = recovery.recover_password()
    elapsed_time = time.time() - start_time
    
    if result:
        print(f"\n[+] Password recovery successful!")
        print(f"[+] Password: '{result}'")
        print(f"[+] Time taken: {elapsed_time:.2f} seconds")
        return 0
    else:
        print(f"\n[-] Password recovery failed.")
        print(f"[-] Time taken: {elapsed_time:.2f} seconds")
        return 1


if __name__ == "__main__":
    sys.exit(main())
