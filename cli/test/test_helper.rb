# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../../core/lib", __dir__)

require "dotenvcrypt"

require "minitest/autorun"
require "tempfile"
require "fileutils"
require "open3"
require "securerandom"

# Cheap scrypt cost for tests that encrypt. Decrypt reads the cost from each
# file, so files written with it decrypt cheaply too.
TEST_SCRYPT_PARAMS = { log2_n: 10, r: 8, p: 1 }.freeze
