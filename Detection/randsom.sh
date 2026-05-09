# Create test directory and files
mkdir -p ./test_ransom_dir
echo "test" > ./test_ransom_dir/test.txt

# Create a suspicious file
touch ./test_ransom_dir/suspicious.encrypted

# "Encrypt" all files by adding an extension and modifying content
for file in ./test_ransom_dir/*.txt; do
    if [ -f "$file" ]; then
        # Create "encrypted" version
        echo "ENCRYPTED:$(cat $file)" > "${file}.encrypted"
        # Remove original (simulating ransomware)
        rm "$file"
    fi
done

# Create ransom note
cat > ./test_ransom_dir/README_FOR_DECRYPT.txt << 'EOF'
!!! YOUR FILES HAVE BEEN ENCRYPTED !!!

To decrypt your files, you must pay 0.5 Bitcoin to:
1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

After payment, contact: decrypt2024@onionmail.org
Include your victim ID: VICTIM-$(hostname)-$(date +%s)

DO NOT ATTEMPT TO DECRYPT FILES YOURSELF!
This will cause permanent data loss.
EOF

echo "Simulated encryption of 50 files completed"