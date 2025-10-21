#!/usr/bin/env python3
import os
import paramiko
import threading
from scp import SCPClient
from datetime import datetime
import logging

# Configure logging with date-based filename
current_date = datetime.now().strftime("%Y-%m-%d")
log_filename = f"remote_{current_date}.log"
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(log_filename),
        logging.StreamHandler()
    ]
)

class RemoteFileTransfer:
    def __init__(self):
        self.lock = threading.Lock()
        self.transferred_files = 0
        self.skipped_files = 0
        self.failed_files = 0

    def file_remote_to_local(self, host, username, password, remote_dir, files_to_download, port=22, local_base_path='./remote_data/'):
        """Transfer files from remote host to local machine if they don't exist locally"""
        local_path = os.path.join(local_base_path, host)
        os.makedirs(local_path, exist_ok=True)
        
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        try:
            key_path = os.path.join('keys', password)
            if not os.path.exists(key_path):
                logging.error(f"SSH key not found: {key_path} for host {host}")
                return
            
            ssh_client.connect(host, port, username, key_filename=key_path, timeout=10)
            
            with SCPClient(ssh_client.get_transport(), socket_timeout=15.0) as scpclient:
                for filename in files_to_download:
                    remote_file = os.path.join(remote_dir, filename)
                    local_file = os.path.join(local_path, filename)
                    
                    if os.path.exists(local_file):
                        with self.lock:
                            self.skipped_files += 1
                        logging.info(f"{host} - File exists locally: {filename}")
                        continue
                    
                    try:
                        start_time = datetime.now()
                        scpclient.get(remote_file, local_path)
                        transfer_time = (datetime.now() - start_time).total_seconds()
                        
                        with self.lock:
                            self.transferred_files += 1
                        logging.info(f"{host} - Successfully downloaded {filename} in {transfer_time:.2f}s")
                        
                    except FileNotFoundError:
                        with self.lock:
                            self.failed_files += 1
                        logging.warning(f"{host} - File not found: {remote_file}")
                    except Exception as e:
                        with self.lock:
                            self.failed_files += 1
                        logging.error(f"{host} - Error downloading {filename}: {str(e)}")
                        
        except paramiko.AuthenticationException:
            logging.error(f"{host} - Authentication failed")
        except paramiko.SSHException as e:
            logging.error(f"{host} - SSH connection error: {str(e)}")
        except Exception as e:
            logging.error(f"{host} - Unexpected error: {str(e)}")
        finally:
            ssh_client.close()

    def multithread(self, host_list, remote_path, files_to_download):
        """Handle multiple hosts with threading"""
        if not host_list:
            logging.warning("No hosts provided in host_list")
            return
            
        threads = []
        for ip, username, password in host_list:
            thread = threading.Thread(
                target=self.file_remote_to_local,
                args=(ip, username, password, remote_path, files_to_download)
            )
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        logging.info(f"\nTransfer summary:")
        logging.info(f"Successfully transferred: {self.transferred_files} files")
        logging.info(f"Skipped (already exists): {self.skipped_files} files")
        logging.info(f"Failed transfers: {self.failed_files} files")

if __name__ == "__main__":
    transfer = RemoteFileTransfer()
    
    host_list = [
        # ('144.172.97.228', 'root', '144.172.97.228.key'),
        # ('104.194.157.106', 'root', '104.194.157.106.key'),
        ('95.182.100.50', 'root', '95.182.100.50.key')
    ]
    
    remote_path = '~/HMap/data'
    
    # Define files to download in main function
    files_to_download = [
        'Hhitlist-service_2025-04-27',
        'Hhitlist-os_2025-04-27',
        'Hhitlist-dns_2025-04-27',
        'Hhitlist-geo_2025-04-27'
    ]
    
    logging.info("Starting remote file transfer process...")
    transfer.multithread(host_list, remote_path, files_to_download)
    logging.info("File transfer process completed.")