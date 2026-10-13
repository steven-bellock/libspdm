#!/bin/bash

# Checks that the crypto fault injection layer in unit_test/cryptlib_fault matches the crypto
# backend API headers, by generating it again.

set -e

# Change directory to top of repository.
cd `dirname $0`
cd ../

./script/generate_cryptlib_fault.sh
git diff --exit-code unit_test/cryptlib_fault
