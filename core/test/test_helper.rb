# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "dotenvcrypt-core"

require "minitest/autorun"
require "tempfile"
require "securerandom"

# Cheap scrypt cost for tests that encrypt. Decrypt reads the cost from each
# file, so files written with it decrypt cheaply too. Tests that check the
# defaults construct an Encryptor without it.
TEST_SCRYPT_PARAMS = { log2_n: 10, r: 8, p: 1 }.freeze
