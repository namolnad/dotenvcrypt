# frozen_string_literal: true

require "test_helper"

# Format versioning, KDF and migration behaviour of Encryptor.
class EncryptorFormatTest < Minitest::Test
  Encryptor = Dotenvcrypt::Core::Encryptor

  FIXTURES = File.expand_path("fixtures", __dir__)
  FIXTURE_PLAINTEXT = "DATABASE_URL=postgres://localhost/fixture\nAPI_KEY=fixture-not-a-secret\n"
  V1_FIXTURE_KEY = "v1-fixture-throwaway-key"
  V2_FIXTURE_KEY = "v2-fixture-throwaway-key"

  def setup
    @key = "throwaway-test-key"
    @encryptor = Encryptor.new(@key, scrypt_params: TEST_SCRYPT_PARAMS)
  end

  # --- v1 compatibility -------------------------------------------------

  def test_decrypts_v1_fixture_written_by_previous_release
    v1 = File.read(File.join(FIXTURES, "v1.env.enc"))

    assert_equal 1, Encryptor.format_version(v1)
    assert_equal FIXTURE_PLAINTEXT, Encryptor.new(V1_FIXTURE_KEY).decrypt(v1)
  end

  def test_v1_fixture_with_wrong_key_raises_decryption_error
    v1 = File.read(File.join(FIXTURES, "v1.env.enc"))

    error = assert_raises(Dotenvcrypt::Core::DecryptionError) { Encryptor.new("wrong").decrypt(v1) }
    assert_match(/Invalid key, corrupted file, or tampering detected/, error.message)
  end

  # --- v2 ---------------------------------------------------------------

  def test_decrypts_v2_fixture
    v2 = File.read(File.join(FIXTURES, "v2.env.enc"))

    assert_equal 2, Encryptor.format_version(v2)
    assert_equal FIXTURE_PLAINTEXT, Encryptor.new(V2_FIXTURE_KEY).decrypt(v2)
  end

  def test_v2_round_trip
    encrypted = @encryptor.encrypt(FIXTURE_PLAINTEXT)

    assert encrypted.start_with?("dotenvcrypt:v2:")
    assert_equal 2, Encryptor.format_version(encrypted)
    assert_equal FIXTURE_PLAINTEXT, @encryptor.decrypt(encrypted)
  end

  def test_v2_tolerates_trailing_newline
    encrypted = @encryptor.encrypt("A=1") + "\n"

    assert_equal "A=1", @encryptor.decrypt(encrypted)
  end

  # The one encrypt at the default cost: every other test uses
  # TEST_SCRYPT_PARAMS.
  def test_v2_default_scrypt_params_round_trip
    encryptor = Encryptor.new(@key)
    encrypted = encryptor.encrypt("A=1")

    defaults = Encryptor::DEFAULT_SCRYPT_PARAMS
    assert_equal({ log2_n: 16, r: 8, p: 1 }, defaults)
    assert_equal [Encryptor::KDF_SCRYPT, 16, 8, 1], decode(encrypted).byteslice(0, 4).unpack("C4")
    assert_equal "A=1", encryptor.decrypt(encrypted)
  end

  def test_v2_writes_injected_scrypt_params_and_fresh_salt
    a = decode(@encryptor.encrypt("A=1"))
    b = decode(@encryptor.encrypt("A=1"))

    params = TEST_SCRYPT_PARAMS
    assert_equal [Encryptor::KDF_SCRYPT, params[:log2_n], params[:r], params[:p]], a.byteslice(0, 4).unpack("C4")
    refute_equal salt_of(a), salt_of(b)
  end

  def test_out_of_range_scrypt_params_rejected_at_construction
    [{ log2_n: 0, r: 8, p: 1 }, { log2_n: 21, r: 8, p: 1 }, { log2_n: 10, r: 0, p: 1 },
     { log2_n: 10, r: 8, p: 17 }, { log2_n: 10, r: "8", p: 1 }, { log2_n: 17, r: 32, p: 8 }].each do |params|
      assert_raises(ArgumentError, params.inspect) { Encryptor.new(@key, scrypt_params: params) }
    end
  end

  # Decodes a v2 payload by hand, following docs/format.md, to pin the layout
  # that other implementations (Switchyard) rely on.
  def test_v2_layout_matches_spec
    encrypted = @encryptor.encrypt("SPEC=1")
    data = decode(encrypted)

    header = data.byteslice(0, 20)
    _kdf, log2_n, r, p = header.unpack("C4")
    salt = header.byteslice(4, 16)
    iv = data.byteslice(20, 12)
    tag = data.byteslice(32, 16)
    ciphertext = data.byteslice(48..)

    key = OpenSSL::KDF.scrypt(@key, salt: salt, N: 2**log2_n, r: r, p: p, length: 32)

    assert_equal "SPEC=1", gcm_open(key, iv, tag, ciphertext, "dotenvcrypt:v2:" + header)
    assert_raises(OpenSSL::Cipher::CipherError) { gcm_open(key, iv, tag, ciphertext, "") }
  end

  def test_v2_wrong_key_raises_decryption_error
    encrypted = @encryptor.encrypt("SECRET=value")

    error = assert_raises(Dotenvcrypt::Core::DecryptionError) { Encryptor.new("wrong-key").decrypt(encrypted) }
    assert_match(/Invalid key, corrupted file, or tampering detected/, error.message)
  end

  def test_v2_tampered_salt_raises_decryption_error
    assert_tampering_detected { |data| flip_byte(data, 4) }
  end

  def test_v2_tampered_kdf_params_raise_decryption_error
    # log2 N one lower: still within bounds, so this reaches authentication.
    assert_tampering_detected { |data| data.dup.tap { |d| d.setbyte(1, d.getbyte(1) - 1) } }
  end

  def test_v2_tampered_iv_raises_decryption_error
    assert_tampering_detected { |data| flip_byte(data, 20) }
  end

  def test_v2_tampered_tag_raises_decryption_error
    assert_tampering_detected { |data| flip_byte(data, 32) }
  end

  def test_v2_tampered_ciphertext_raises_decryption_error
    assert_tampering_detected { |data| flip_byte(data, data.bytesize - 1) }
  end

  def test_v2_truncated_raises_invalid_format_error
    error = assert_raises(Dotenvcrypt::Core::InvalidFormatError) do
      @encryptor.decrypt("dotenvcrypt:v2:" + ["short"].pack("m0"))
    end
    assert_match(/too short/, error.message)
  end

  def test_v2_unknown_kdf_raises_invalid_format_error
    data = decode(@encryptor.encrypt("A=1"))
    data.setbyte(0, 99)

    error = assert_raises(Dotenvcrypt::Core::InvalidFormatError) { @encryptor.decrypt(encode(data)) }
    assert_match(/unknown key derivation function id 99/, error.message)
  end

  def test_v2_out_of_range_kdf_params_rejected_before_derivation
    data = decode(@encryptor.encrypt("A=1"))
    data.setbyte(1, 40) # N = 2**40 would need terabytes

    error = assert_raises(Dotenvcrypt::Core::InvalidFormatError) { @encryptor.decrypt(encode(data)) }
    assert_match(/scrypt parameters out of range/, error.message)
  end

  # log2 N = 17, r = 32, p = 8: 512 MiB, under the memory cap, but p * r * N
  # = 2**25 is over the work cap. Deriving with these would take seconds, so
  # a fast rejection also shows it happens before derivation.
  def test_v2_kdf_params_over_work_cap_rejected_before_derivation
    data = decode(@encryptor.encrypt("A=1"))
    data.setbyte(1, 17)
    data.setbyte(2, 32)
    data.setbyte(3, 8)

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = assert_raises(Dotenvcrypt::Core::InvalidFormatError) { @encryptor.decrypt(encode(data)) }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_match(/scrypt parameters out of range/, error.message)
    assert_operator elapsed, :<, 0.5
  end

  def test_work_cap_keeps_largest_memory_params_legal
    assert_operator 1 * 8 * 2**20, :<=, Encryptor::MAX_SCRYPT_WORK
    Encryptor.new(@key, scrypt_params: { log2_n: 20, r: 8, p: 1 })
  end

  def test_v2_invalid_base64_raises_invalid_format_error
    assert_raises(Dotenvcrypt::Core::InvalidFormatError) { @encryptor.decrypt("dotenvcrypt:v2:not base64!!") }
  end

  # --- versioning -------------------------------------------------------

  def test_unknown_version_raises_unsupported_version_error
    future = "dotenvcrypt:v3:" + ["anything"].pack("m0")

    error = assert_raises(Dotenvcrypt::Core::UnsupportedVersionError) { @encryptor.decrypt(future) }
    assert_match(/Unsupported file format v3/, error.message)
    assert_match(/Upgrade dotenvcrypt/, error.message)
    assert_kind_of Dotenvcrypt::Core::DecryptionError, error
  end

  def test_marker_without_version_raises_invalid_format_error
    error = assert_raises(Dotenvcrypt::Core::InvalidFormatError) { @encryptor.decrypt("dotenvcrypt:garbage") }
    assert_match(/no format version/, error.message)
  end

  def test_encrypt_with_empty_key_raises_encryption_error
    assert_raises(Dotenvcrypt::Core::EncryptionError) { Encryptor.new("", scrypt_params: TEST_SCRYPT_PARAMS).encrypt("A=1") }
  end

  # --- reencrypt and upgrade -------------------------------------------

  def test_reencrypt_round_trips_under_new_key_only
    encrypted = @encryptor.encrypt(FIXTURE_PLAINTEXT)
    new_key = Encryptor.generate_key

    rekeyed = @encryptor.reencrypt(encrypted, new_key)

    assert_equal 2, Encryptor.format_version(rekeyed)
    assert_equal FIXTURE_PLAINTEXT, Encryptor.new(new_key).decrypt(rekeyed)
    assert_raises(Dotenvcrypt::Core::DecryptionError) { @encryptor.decrypt(rekeyed) }
  end

  def test_reencrypt_keeps_injected_scrypt_params
    rekeyed = @encryptor.reencrypt(@encryptor.encrypt("A=1"), "another-key")

    assert_equal TEST_SCRYPT_PARAMS[:log2_n], decode(rekeyed).getbyte(1)
  end

  def test_reencrypt_upgrades_v1
    v1 = File.read(File.join(FIXTURES, "v1.env.enc"))
    old = Encryptor.new(V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    rekeyed = old.reencrypt(v1, "another-key")

    assert_equal 2, Encryptor.format_version(rekeyed)
    assert_equal FIXTURE_PLAINTEXT, Encryptor.new("another-key").decrypt(rekeyed)
  end

  def test_reencrypt_refuses_empty_or_same_key
    encrypted = @encryptor.encrypt("A=1")

    assert_raises(Dotenvcrypt::Core::EncryptionError) { @encryptor.reencrypt(encrypted, "") }
    assert_raises(Dotenvcrypt::Core::EncryptionError) { @encryptor.reencrypt(encrypted, nil) }
    error = assert_raises(Dotenvcrypt::Core::EncryptionError) { @encryptor.reencrypt(encrypted, @key) }
    assert_match(/same as the current key/, error.message)
  end

  def test_reencrypt_with_wrong_current_key_raises_decryption_error
    encrypted = Encryptor.new("other", scrypt_params: TEST_SCRYPT_PARAMS).encrypt("A=1")

    assert_raises(Dotenvcrypt::Core::DecryptionError) { @encryptor.reencrypt(encrypted, "new-key") }
  end

  def test_upgrade_turns_v1_into_v2_under_the_same_key
    v1 = File.read(File.join(FIXTURES, "v1.env.enc"))
    encryptor = Encryptor.new(V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    upgraded = encryptor.upgrade(v1)

    assert_equal 2, Encryptor.format_version(upgraded)
    assert_equal FIXTURE_PLAINTEXT, encryptor.decrypt(upgraded)
  end

  # --- keygen -----------------------------------------------------------

  def test_weak_key
    assert Encryptor.weak_key?("x" * 31)
    assert Encryptor.weak_key?("correct horse battery staple and then some more words")
    assert Encryptor.weak_key?("#{"a" * 40}\n")
    assert Encryptor.weak_key?("")
    assert Encryptor.weak_key?(nil)
    refute Encryptor.weak_key?(SecureRandom.alphanumeric(32))
    refute Encryptor.weak_key?(SecureRandom.alphanumeric(52))
    refute Encryptor.weak_key?(Encryptor.generate_key)
  end

  def test_generate_key_is_64_hex_chars_and_random
    a = Encryptor.generate_key
    b = Encryptor.generate_key

    assert_match(/\A[0-9a-f]{64}\z/, a)
    refute_equal a, b
  end

  def test_generated_key_round_trips
    key = Encryptor.generate_key
    encryptor = Encryptor.new(key, scrypt_params: TEST_SCRYPT_PARAMS)

    assert_equal "A=1", encryptor.decrypt(encryptor.encrypt("A=1"))
  end

  private

  def decode(encrypted)
    encrypted.delete_prefix("dotenvcrypt:v2:").unpack1("m0")
  end

  def encode(data)
    "dotenvcrypt:v2:" + [data].pack("m0")
  end

  def salt_of(data)
    data.byteslice(4, 16)
  end

  def flip_byte(data, index)
    data.dup.tap { |d| d.setbyte(index, d.getbyte(index) ^ 0x01) }
  end

  def assert_tampering_detected
    data = decode(@encryptor.encrypt("SECRET=value"))
    tampered = encode(yield(data))

    error = assert_raises(Dotenvcrypt::Core::DecryptionError) { @encryptor.decrypt(tampered) }
    refute_kind_of Dotenvcrypt::Core::InvalidFormatError, error
  end

  def gcm_open(key, iv, tag, ciphertext, aad)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.decrypt
    cipher.key = key
    cipher.iv = iv
    cipher.auth_tag = tag
    cipher.auth_data = aad
    cipher.update(ciphertext) + cipher.final
  end
end
