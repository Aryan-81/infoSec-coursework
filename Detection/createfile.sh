mkdir -p ./test_ransom_dir
echo "test" > ./test_ransom_dir/test.txt
for i in {1..50}; do cp ./test_ransom_dir/test.txt ./test_ransom_dir/test$i.txt; done