#!/bin/bash

# Path to the Python script
SCRIPT="runner.py"

# Generate the log file name with the current date
LOG_FILE="runner_$(date +%Y-%m-%d).log"

# Check if the script exists
if [ ! -f "$SCRIPT" ]; then
    echo "Error: $SCRIPT not found!"
    exit 1
fi

# Record start time
start_time=$(date +"%Y-%m-%d %H:%M:%S")
echo "HMap started at: $start_time"

# Run the Python script with nohup and unbuffered output
nohup python3 -u "$SCRIPT" > "$LOG_FILE" 2>&1 &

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

# Print the duration in hours, minutes, and seconds
echo "HMap duration: ${hours} hours, ${minutes} minutes, ${seconds} seconds"
