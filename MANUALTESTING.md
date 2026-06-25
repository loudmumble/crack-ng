# crack-ng Manual Testing Guide

## 1. Identification Testing

Verify that crack-ng correctly identifies various hash types.

```bash
# Test NTLM identification
./target/release/crack-ng --identify '32ed87b87c427c7a25c2ba7f01a6812b'

# Test Bcrypt identification
./target/release/crack-ng --identify '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'

# Test MD5 identification
./target/release/crack-ng --identify '5f4dcc3b5aa765d61d8327deb882cf99'
```

## 2. Cracking Testing

### 2.1 Dictionary Attack
```bash
# Create a test hash (MD5: 'password')
echo -n "password" | md5sum | awk '{print $1}' > test.hash
# Create a wordlist
echo -e "admin\nroot\npassword\n123456" > words.txt

# Crack it
./target/release/crack-ng test.hash words.txt
```

### 2.2 Cascade Attack
```bash
# Run cascade on a simple hash
./target/release/crack-ng test.hash --cascade
```

## 3. Session & Database

### 3.1 Session Persistence
```bash
# Start a named session
./target/release/crack-ng test.hash words.txt --session test_run
# Kill with Ctrl+C
# Resume
./target/release/crack-ng --resume test_run
```

### 3.2 Database Export
```bash
# Export all recovered hashes
./target/release/crack-ng --no-tui --export results.json
```

## 4. Hardware Detection

```bash
# Verify GPU detection and workload auto-tuning
./target/release/crack-ng --identify test.hash --verbose
```
