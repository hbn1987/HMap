#!/bin/bash

# Path to the Python script
SCRIPT="runner.py"

# Generate the log file name with the current date
LOG_FILE="runner_$(date +%Y-%m-%d).log"

# Redirect all echo output to the log file and terminal
exec > >(tee -a "$LOG_FILE") 2>&1

# Check if the script exists
if [ ! -f "$SCRIPT" ]; then
    echo "Error: $SCRIPT not found!"
    exit 1
fi

# Record start time
start_time=$(date +"%Y-%m-%d %H:%M:%S")
echo "HMap started at: $start_time"

# Run the Python script with nohup and unbuffered output
nohup python3 -u "$SCRIPT" >> "$LOG_FILE" 2>&1 &

# Get the process ID of the last background command
PID=$!
echo "HMap started with PID $PID"

# Wait for the Python script to finish
wait $PID

# Record end time
end_time=$(date +"%Y-%m-%d %H:%M:%S")
echo "HMap ended at: $end_time"

start_seconds=$(date -d "$start_time" +%s)
end_seconds=$(date -d "$end_time" +%s)
duration=$((end_seconds - start_seconds))

hours=$((duration / 3600))
minutes=$(((duration % 3600) / 60))
seconds=$((duration % 60))

echo "Killing all nmap processes..."
pkill nmap
if [ $? -eq 0 ]; then
    echo "All nmap processes have been killed successfully."
else
    echo "No nmap processes found or failed to kill."
fi

# Print the duration in hours, minutes, and seconds
echo "HMap duration: ${hours} hours, ${minutes} minutes, ${seconds} seconds"

DB_SCRIPT="tools/DB_asset.py"

# Run the DB script
echo "Running DB script: $DB_SCRIPT"
python3 "$DB_SCRIPT"
if [ $? -eq 0 ]; then
    echo "DB script completed successfully."
else
    echo "Error: DB script execution failed."
fi