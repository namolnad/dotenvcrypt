# frozen_string_literal: true

require "test_helper"

class CommandsTest < Minitest::Test
  V1_FIXTURE = File.expand_path("../../core/test/fixtures/v1.env.enc", __dir__)
  V1_FIXTURE_KEY = "v1-fixture-throwaway-key"
  FIXTURE_PLAINTEXT = "DATABASE_URL=postgres://localhost/fixture\nAPI_KEY=fixture-not-a-secret\n"
  LIB_DIR = File.expand_path("../lib", __dir__)
  EXECUTABLE = File.expand_path("../bin/dotenvcrypt", __dir__)

  def setup
    @key = "test-key"
    @commands = Dotenvcrypt::CLI::Commands.new(key: @key, scrypt_params: TEST_SCRYPT_PARAMS)
    @temp_dir = Dir.mktmpdir
    @unencrypted_file = File.join(@temp_dir, "test.env")
    @encrypted_file = File.join(@temp_dir, "test.env.enc")
  end

  def teardown
    FileUtils.rm_rf(@temp_dir)
  end

  def test_encrypt_file_creates_encrypted_file
    File.write(@unencrypted_file, "SECRET=value123")

    # Capture output
    output = capture_io do
      @commands.encrypt_file(@unencrypted_file, @encrypted_file)
    end

    assert File.exist?(@encrypted_file)
    assert_match(/Encrypted.*test\.env.*test\.env\.enc/, output.join)

    # Verify it can be decrypted
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key, scrypt_params: TEST_SCRYPT_PARAMS)
    decrypted = encryptor.decrypt(File.read(@encrypted_file))
    assert_equal "SECRET=value123", decrypted
  end

  def test_encrypt_file_exits_on_missing_file
    assert_exit_with_code(1) do
      capture_io do
        @commands.encrypt_file("/nonexistent/file.env", @encrypted_file)
      end
    end
  end

  def test_decrypt_file_outputs_decrypted_content
    # First encrypt a file
    File.write(@unencrypted_file, "KEY1=value1\nKEY2=value2")
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key, scrypt_params: TEST_SCRYPT_PARAMS)
    File.write(@encrypted_file, encryptor.encrypt(File.read(@unencrypted_file)))

    output = capture_io do
      @commands.decrypt_file(@encrypted_file)
    end

    assert_match(/KEY1=value1/, output.join)
    assert_match(/KEY2=value2/, output.join)
  end

  def test_decrypt_file_exits_on_missing_file
    assert_exit_with_code(1) do
      capture_io do
        @commands.decrypt_file("/nonexistent/file.enc")
      end
    end
  end

  def test_decrypt_file_exits_on_wrong_key
    # Encrypt with one key
    File.write(@unencrypted_file, "SECRET=value")
    encryptor1 = Dotenvcrypt::Core::Encryptor.new("correct-key", scrypt_params: TEST_SCRYPT_PARAMS)
    File.write(@encrypted_file, encryptor1.encrypt(File.read(@unencrypted_file)))

    # Try to decrypt with wrong key
    wrong_commands = Dotenvcrypt::CLI::Commands.new(key: "wrong-key", scrypt_params: TEST_SCRYPT_PARAMS)

    assert_exit_with_code(1) do
      capture_io do
        wrong_commands.decrypt_file(@encrypted_file)
      end
    end
  end

  def test_edit_file_updates_encrypted_file
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key, scrypt_params: TEST_SCRYPT_PARAMS)
    File.write(@encrypted_file, encryptor.encrypt("A=1\n"))

    out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_equal "A=1\nB=2\n", encryptor.decrypt(File.read(@encrypted_file))
    assert_match(/Encrypted and saved/, out)
    refute_match(/Upgraded/, err)
  end

  def test_edit_file_leaves_unchanged_v2_file_untouched
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key, scrypt_params: TEST_SCRYPT_PARAMS)
    original = encryptor.encrypt("A=1\n")
    File.write(@encrypted_file, original)

    _out, err = with_editor { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_equal original, File.read(@encrypted_file)
    refute_match(/Upgraded/, err)
  end

  def test_edit_file_leaves_unchanged_v1_file_untouched_and_suggests_upgrade
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    out, err = with_editor { capture_io { commands.edit_file(@encrypted_file) } }

    assert_equal File.binread(V1_FIXTURE), File.binread(@encrypted_file)
    assert_match(/No changes/, out)
    assert_match(/legacy v1 format/, err)
    assert_includes err, "dotenvcrypt upgrade #{@encrypted_file}"
    assert_match(/0\.8\.0/, err)
    refute_match(/Upgraded/, err)
    refute_match(/looks weak/, err)
  end

  def test_edit_file_migrates_edited_v1_file_to_v2
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = with_editor(appending: "NEW=1") { capture_io { commands.edit_file(@encrypted_file) } }

    migrated = File.read(@encrypted_file)
    assert_equal 2, Dotenvcrypt::Core::Encryptor.format_version(migrated)
    assert_equal FIXTURE_PLAINTEXT + "NEW=1\n", Dotenvcrypt::Core::Encryptor.new(V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS).decrypt(migrated)
    assert_match(/Upgraded/, err)
  end

  def test_edit_file_keeps_file_mode
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))
    File.chmod(0o640, @encrypted_file)

    with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_equal 0o640, File.stat(@encrypted_file).mode & 0o777
    assert_equal ["editor", "test.env.enc"], Dir.children(@temp_dir).sort
  end

  def test_edit_file_with_wrong_key_leaves_v1_file_untouched
    FileUtils.cp(V1_FIXTURE, @encrypted_file)

    assert_exit_with_code(1) do
      with_editor { capture_io { @commands.edit_file(@encrypted_file) } }
    end
    assert_equal File.read(V1_FIXTURE), File.read(@encrypted_file)
  end

  def test_edit_file_exits_on_missing_file
    assert_exit_with_code(1) do
      capture_io do
        @commands.edit_file("/nonexistent/file.enc")
      end
    end
  end

  def test_encrypt_file_writes_v2
    File.write(@unencrypted_file, "SECRET=value123")

    capture_io { @commands.encrypt_file(@unencrypted_file, @encrypted_file) }

    assert_equal 2, Dotenvcrypt::Core::Encryptor.format_version(File.read(@encrypted_file))
  end

  def test_decrypt_file_reads_v1
    out, _err = capture_io do
      Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS).decrypt_file(V1_FIXTURE)
    end

    assert_equal FIXTURE_PLAINTEXT, out
  end

  def test_decrypt_file_errors_go_to_stderr_not_stdout
    File.write(@encrypted_file, Dotenvcrypt::Core::Encryptor.new("correct-key", scrypt_params: TEST_SCRYPT_PARAMS).encrypt("A=1"))

    out, err = capture_io do
      assert_exit_with_code(1) { @commands.decrypt_file(@encrypted_file) }
    end
    assert_empty out
    assert_match(/Invalid key, corrupted file, or tampering detected/, err)
  end

  def test_decrypt_file_reports_unsupported_version
    File.write(@encrypted_file, "dotenvcrypt:v3:" + ["future"].pack("m0"))

    _out, err = capture_io do
      assert_exit_with_code(1) { @commands.decrypt_file(@encrypted_file) }
    end
    assert_match(/Unsupported file format v3/, err)
  end

  def test_keygen_prints_a_random_hex_key
    first, = capture_io { Dotenvcrypt::CLI::Commands.keygen }
    second, = capture_io { Dotenvcrypt::CLI::Commands.keygen }

    assert_match(/\Adck1_[0-9a-f]{64}\n\z/, first)
    refute_equal first, second
  end

  # keygen must work with no key configured and must not prompt for one. The
  # sandboxed HOME, XDG_CONFIG_HOME and working directory keep the executable
  # away from any real key file.
  def test_keygen_executable_needs_no_key
    env = { "HOME" => @temp_dir, "XDG_CONFIG_HOME" => @temp_dir, "DOTENVCRYPT_KEY" => nil }
    out, err, status = Open3.capture3(env, RbConfig.ruby, "-I", LIB_DIR, EXECUTABLE, "keygen",
                                      chdir: @temp_dir, stdin_data: "")

    assert status.success?, err
    assert_match(/\Adck1_[0-9a-f]{64}\n\z/, out)
  end

  # --- upgrade -----------------------------------------------------------

  def test_upgrade_file_turns_v1_into_v2_with_the_same_key
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.upgrade_file(@encrypted_file) }

    upgraded = File.read(@encrypted_file)
    assert_equal 2, Dotenvcrypt::Core::Encryptor.format_version(upgraded)
    assert_equal FIXTURE_PLAINTEXT, Dotenvcrypt::Core::Encryptor.new(V1_FIXTURE_KEY).decrypt(upgraded)
    assert_match(/Upgraded .* from format v1 to v2/, err)
    assert_equal ["test.env.enc"], Dir.children(@temp_dir)
  end

  def test_upgrade_file_leaves_v2_file_untouched
    original = encrypt_with(@key, "A=1\n")
    File.write(@encrypted_file, original)

    out, err = capture_io { @commands.upgrade_file(@encrypted_file) }

    assert_equal original, File.read(@encrypted_file)
    assert_match(/already in the current format/, out)
    assert_empty err
  end

  def test_upgrade_file_with_wrong_key_leaves_file_untouched
    FileUtils.cp(V1_FIXTURE, @encrypted_file)

    capture_io { assert_exit_with_code(1) { @commands.upgrade_file(@encrypted_file) } }

    assert_equal File.binread(V1_FIXTURE), File.binread(@encrypted_file)
  end

  # --- rekey -------------------------------------------------------------

  def test_rekey_file_round_trips_and_old_key_no_longer_opens
    File.write(@encrypted_file, encrypt_with(@key, FIXTURE_PLAINTEXT))
    new_key = Dotenvcrypt::Core::Encryptor.generate_key

    out, err = capture_io { @commands.rekey_file(@encrypted_file, new_key) }

    rekeyed = File.read(@encrypted_file)
    assert_equal FIXTURE_PLAINTEXT, Dotenvcrypt::Core::Encryptor.new(new_key).decrypt(rekeyed)
    assert_raises(Dotenvcrypt::Core::DecryptionError) { Dotenvcrypt::Core::Encryptor.new(@key).decrypt(rekeyed) }
    assert_match(/Re-encrypted .*test\.env\.enc/, out)
    refute_includes out + err, new_key
    refute_includes out + err, @key
  end

  def test_rekey_file_creates_no_other_file
    File.write(@encrypted_file, encrypt_with(@key, FIXTURE_PLAINTEXT))

    capture_io { @commands.rekey_file(@encrypted_file, Dotenvcrypt::Core::Encryptor.generate_key) }

    assert_equal ["test.env.enc"], Dir.children(@temp_dir)
    refute_includes File.read(@encrypted_file), "fixture-not-a-secret"
  end

  def test_rekey_file_keeps_file_mode_and_symlink
    target = File.join(@temp_dir, "real.env.enc")
    File.write(target, encrypt_with(@key, "A=1\n"))
    File.chmod(0o600, target)
    File.symlink(target, @encrypted_file)

    capture_io { @commands.rekey_file(@encrypted_file, Dotenvcrypt::Core::Encryptor.generate_key) }

    assert File.symlink?(@encrypted_file)
    assert_equal 0o600, File.stat(target).mode & 0o777
    assert_equal ["real.env.enc", "test.env.enc"], Dir.children(@temp_dir).sort
  end

  def test_rekey_file_with_wrong_current_key_leaves_file_byte_identical
    original = encrypt_with("some-other-key", "A=1\n")
    File.write(@encrypted_file, original)

    _out, err = capture_io do
      assert_exit_with_code(1) { @commands.rekey_file(@encrypted_file, Dotenvcrypt::Core::Encryptor.generate_key) }
    end

    assert_equal original, File.binread(@encrypted_file)
    assert_match(/Decryption with the current key failed/, err)
    assert_equal ["test.env.enc"], Dir.children(@temp_dir)
  end

  def test_rekey_file_refuses_same_or_empty_new_key
    original = encrypt_with(@key, "A=1\n")
    File.write(@encrypted_file, original)

    ["", @key].each do |new_key|
      _out, err = capture_io { assert_exit_with_code(1) { @commands.rekey_file(@encrypted_file, new_key) } }
      assert_match(/New key is (empty|the same as the current key)/, err)
      assert_equal original, File.binread(@encrypted_file)
    end
  end

  def test_rekey_file_upgrades_v1
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)
    new_key = Dotenvcrypt::Core::Encryptor.generate_key

    _out, err = capture_io { commands.rekey_file(@encrypted_file, new_key) }

    rekeyed = File.read(@encrypted_file)
    assert_equal 2, Dotenvcrypt::Core::Encryptor.format_version(rekeyed)
    assert_equal FIXTURE_PLAINTEXT, Dotenvcrypt::Core::Encryptor.new(new_key).decrypt(rekeyed)
    assert_match(/Upgraded/, err)
  end

  # The real executable, in a sandboxed HOME and working directory, so that
  # option parsing after the command and the new-key sources are covered.
  def test_rekey_executable_with_new_key_file_and_env
    old_key = Dotenvcrypt::Core::Encryptor.generate_key
    file_key = Dotenvcrypt::Core::Encryptor.generate_key
    env_key = Dotenvcrypt::Core::Encryptor.generate_key
    File.write(@encrypted_file, encrypt_with(old_key, "A=1\n"))
    key_file = File.join(@temp_dir, "new.key")
    File.write(key_file, "#{file_key}\n")

    out, err, status = run_executable({ "DOTENVCRYPT_KEY" => old_key }, "rekey", "--new-key-file", key_file, @encrypted_file)
    assert status.success?, err
    assert_equal "A=1\n", Dotenvcrypt::Core::Encryptor.new(file_key).decrypt(File.read(@encrypted_file))
    [old_key, file_key].each { |key| refute_includes out + err, key }

    out, err, status = run_executable({ "DOTENVCRYPT_KEY" => file_key, "DOTENVCRYPT_NEW_KEY" => env_key }, "rekey", @encrypted_file)
    assert status.success?, err
    assert_equal "A=1\n", Dotenvcrypt::Core::Encryptor.new(env_key).decrypt(File.read(@encrypted_file))
    [file_key, env_key].each { |key| refute_includes out + err, key }
  end

  def test_new_key_file_rejected_outside_rekey
    _out, err, status = run_executable({ "DOTENVCRYPT_KEY" => "k" }, "decrypt", "--new-key-file", "x", @encrypted_file)

    refute status.success?
    assert_match(/only applies to rekey/, err)
  end

  # --- weak-key warning ----------------------------------------------------

  def test_encrypt_warns_once_for_a_weak_key
    File.write(@unencrypted_file, "A=1")

    _out, err = capture_io { @commands.encrypt_file(@unencrypted_file, @encrypted_file) }

    assert_equal 1, err.scan(/looks weak/).size
    assert_match(/dotenvcrypt keygen/, err)
    assert_match(/dotenvcrypt rekey/, err)
    assert_match(/rekey protects new copies only/, err)
    assert_match(/ever public, also rotate the secrets inside it/, err)
  end

  def test_weak_key_warning_by_key_shape
    {
      "x" * 31 => true,
      "correct horse battery staple and then some more words" => true,
      "abcdefghijklmnopqrstuvwxyz0123456789\tABCDEF" => true,
      SecureRandom.alphanumeric(32) => false,
      SecureRandom.alphanumeric(52) => false,
      Dotenvcrypt::Core::Encryptor.generate_key => false
    }.each do |key, warns|
      File.write(@unencrypted_file, "A=1")
      commands = Dotenvcrypt::CLI::Commands.new(key: key, scrypt_params: TEST_SCRYPT_PARAMS)

      _out, err = capture_io { commands.encrypt_file(@unencrypted_file, @encrypted_file) }

      assert_equal warns, err.include?("looks weak"), "key of length #{key.length}"
    end
  end

  def test_decrypt_never_warns_about_a_weak_key
    File.write(@encrypted_file, encrypt_with(@key, "A=1"))

    _out, err = capture_io { @commands.decrypt_file(@encrypted_file) }

    assert_empty err
  end

  def test_edit_that_writes_warns_about_a_weak_key
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))

    _out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_match(/looks weak/, err)
  end

  def test_edit_without_changes_does_not_warn_about_a_weak_key
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))

    _out, err = with_editor { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_empty err
  end

  def test_upgrade_warns_about_a_weak_key
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.upgrade_file(@encrypted_file) }

    assert_match(/looks weak/, err)
  end

  def test_rekey_checks_the_new_key_not_the_old
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))
    generated = Dotenvcrypt::Core::Encryptor.generate_key

    _out, err = capture_io { @commands.rekey_file(@encrypted_file, generated) }
    refute_match(/looks weak/, err)

    commands = Dotenvcrypt::CLI::Commands.new(key: generated, scrypt_params: TEST_SCRYPT_PARAMS)
    _out, err = capture_io { commands.rekey_file(@encrypted_file, "a passphrase") }
    assert_match(/looks weak/, err)
  end

  # --- notice about older v1 copies ----------------------------------------

  HISTORY_NOTICE = /Older copies of .* are still v1/.freeze
  STRONG_KEY = "Kq7vR2mXp9LwT4nB8sYc3HfJ6dGzA1eU5oNiV0tMbW"

  def test_upgrade_of_v1_under_weak_key_prints_history_notice
    File.write(@encrypted_file, encrypt_v1(@key, "A=1\n"))

    _out, err = capture_io { @commands.upgrade_file(@encrypted_file) }

    assert_match(/Upgraded/, err)
    assert_match(HISTORY_NOTICE, err)
    assert_match(/ever public, rotate the secrets inside it/, err)
    assert_operator err.index("Upgraded"), :<, err.index("Older copies")
  end

  def test_upgrade_of_v1_under_strong_key_prints_no_history_notice
    File.write(@encrypted_file, encrypt_v1(STRONG_KEY, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.upgrade_file(@encrypted_file) }

    assert_match(/Upgraded/, err)
    refute_match(HISTORY_NOTICE, err)
    refute_match(/looks weak/, err)
  end

  def test_upgrade_of_v2_prints_no_history_notice
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))

    _out, err = capture_io { @commands.upgrade_file(@encrypted_file) }

    refute_match(HISTORY_NOTICE, err)
  end

  def test_edit_with_changes_of_v1_under_weak_key_prints_history_notice
    File.write(@encrypted_file, encrypt_v1(@key, "A=1\n"))

    _out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_match(HISTORY_NOTICE, err)
  end

  def test_edit_with_changes_of_v1_under_strong_key_prints_no_history_notice
    File.write(@encrypted_file, encrypt_v1(STRONG_KEY, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = with_editor(appending: "B=2") { capture_io { commands.edit_file(@encrypted_file) } }

    assert_match(/Upgraded/, err)
    refute_match(HISTORY_NOTICE, err)
  end

  def test_edit_with_changes_of_v2_prints_no_history_notice
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))

    _out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    refute_match(HISTORY_NOTICE, err)
  end

  def test_rekey_of_v1_notice_follows_the_old_key
    File.write(@encrypted_file, encrypt_v1(@key, "A=1\n"))
    _out, err = capture_io { @commands.rekey_file(@encrypted_file, STRONG_KEY) }
    assert_match(HISTORY_NOTICE, err, "weak old key, strong new key")

    File.write(@encrypted_file, encrypt_v1(STRONG_KEY, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)
    _out, err = capture_io { commands.rekey_file(@encrypted_file, "a weak new passphrase") }
    refute_match(HISTORY_NOTICE, err, "strong old key, weak new key")
    assert_match(/looks weak/, err)
  end

  def test_rekey_of_v2_prints_no_history_notice
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))

    _out, err = capture_io { @commands.rekey_file(@encrypted_file, STRONG_KEY) }

    refute_match(HISTORY_NOTICE, err)
  end

  # --- rotate advice printed once -----------------------------------------

  ROTATE_ADVICE = /rotate the secrets inside it/.freeze

  def test_upgrade_of_v1_under_weak_key_gives_rotate_advice_once
    File.write(@encrypted_file, encrypt_v1(@key, "A=1\n"))

    _out, err = capture_io { @commands.upgrade_file(@encrypted_file) }

    assert_match(/looks weak/, err)
    assert_match(HISTORY_NOTICE, err)
    assert_equal 1, err.scan(ROTATE_ADVICE).size
  end

  def test_edit_with_changes_of_v1_under_weak_key_gives_rotate_advice_once
    File.write(@encrypted_file, encrypt_v1(@key, "A=1\n"))

    _out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_match(/looks weak/, err)
    assert_match(HISTORY_NOTICE, err)
    assert_equal 1, err.scan(ROTATE_ADVICE).size
  end

  def test_rekey_of_v1_with_weak_old_and_new_keys_gives_rotate_advice_once
    File.write(@encrypted_file, encrypt_v1(@key, "A=1\n"))

    _out, err = capture_io { @commands.rekey_file(@encrypted_file, "a weak new passphrase") }

    assert_match(/looks weak/, err)
    assert_match(HISTORY_NOTICE, err)
    assert_equal 1, err.scan(ROTATE_ADVICE).size
  end

  def test_weak_key_warning_keeps_rotate_advice_without_history_notice
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))
    _out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }
    assert_match(/rekey protects new copies only/, err, "edit of a v2 file")

    fresh = Dotenvcrypt::CLI::Commands.new(key: @key, scrypt_params: TEST_SCRYPT_PARAMS)
    _out, err = capture_io { fresh.rekey_file(@encrypted_file, "a weak new passphrase") }
    assert_match(/rekey protects new copies only/, err, "rekey of a v2 file")

    File.write(@encrypted_file, encrypt_v1(STRONG_KEY, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)
    _out, err = capture_io { commands.rekey_file(@encrypted_file, "a weak new passphrase") }
    assert_match(/rekey protects new copies only/, err, "rekey of v1 under a strong old key")
    assert_equal 1, err.scan(ROTATE_ADVICE).size
  end

  def test_decrypt_of_v1_under_weak_key_prints_nothing_on_stderr
    _out, err = capture_io do
      Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY, scrypt_params: TEST_SCRYPT_PARAMS).decrypt_file(V1_FIXTURE)
    end

    assert_empty err
  end

  # --- keygen keys and HKDF --------------------------------------------------

  MALFORMED_MARKED_KEY = "dck1_" + "ab" * 31

  def test_encrypt_with_keygen_key_writes_hkdf_and_warns_nothing
    File.write(@unencrypted_file, "A=1")
    key = Dotenvcrypt::Core::Encryptor.generate_key
    commands = Dotenvcrypt::CLI::Commands.new(key: key, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.encrypt_file(@unencrypted_file, @encrypted_file) }

    assert_empty err
    assert_equal Dotenvcrypt::Core::Encryptor::KDF_HKDF_SHA256, kdf_id_of(File.read(@encrypted_file))
  end

  def test_malformed_keygen_key_falls_back_to_scrypt_and_warns_once
    File.write(@unencrypted_file, "A=1")
    commands = Dotenvcrypt::CLI::Commands.new(key: MALFORMED_MARKED_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.encrypt_file(@unencrypted_file, @encrypted_file) }

    assert_equal 1, err.scan(/not a valid `dotenvcrypt keygen` key/).size
    refute_match(/looks weak/, err)
    assert_equal Dotenvcrypt::Core::Encryptor::KDF_SCRYPT, kdf_id_of(File.read(@encrypted_file))
    assert_equal "A=1", Dotenvcrypt::Core::Encryptor.new(MALFORMED_MARKED_KEY).decrypt(File.read(@encrypted_file))
  end

  def test_malformed_keygen_key_warning_on_rekey_and_never_on_decrypt
    File.write(@encrypted_file, encrypt_with(@key, "A=1\n"))

    _out, err = capture_io { @commands.rekey_file(@encrypted_file, MALFORMED_MARKED_KEY) }
    assert_match(/not a valid `dotenvcrypt keygen` key/, err)

    commands = Dotenvcrypt::CLI::Commands.new(key: MALFORMED_MARKED_KEY, scrypt_params: TEST_SCRYPT_PARAMS)
    _out, err = capture_io { commands.decrypt_file(@encrypted_file) }
    assert_empty err
  end

  def test_rekey_and_upgrade_move_between_scrypt_and_hkdf
    marked = Dotenvcrypt::Core::Encryptor.generate_key
    File.write(@encrypted_file, encrypt_with(STRONG_KEY, "A=1\n"))
    strong = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    capture_io { strong.rekey_file(@encrypted_file, marked) }
    assert_equal Dotenvcrypt::Core::Encryptor::KDF_HKDF_SHA256, kdf_id_of(File.read(@encrypted_file))

    capture_io { Dotenvcrypt::CLI::Commands.new(key: marked, scrypt_params: TEST_SCRYPT_PARAMS).rekey_file(@encrypted_file, STRONG_KEY) }
    assert_equal Dotenvcrypt::Core::Encryptor::KDF_SCRYPT, kdf_id_of(File.read(@encrypted_file))
    assert_equal "A=1\n", Dotenvcrypt::Core::Encryptor.new(STRONG_KEY).decrypt(File.read(@encrypted_file))

    File.write(@encrypted_file, encrypt_v1(marked, "A=1\n"))
    _out, err = capture_io { Dotenvcrypt::CLI::Commands.new(key: marked, scrypt_params: TEST_SCRYPT_PARAMS).upgrade_file(@encrypted_file) }
    assert_equal Dotenvcrypt::Core::Encryptor::KDF_HKDF_SHA256, kdf_id_of(File.read(@encrypted_file))
    refute_match(HISTORY_NOTICE, err)
  end

  def test_upgrade_notice_names_hkdf_for_a_keygen_key
    marked = Dotenvcrypt::Core::Encryptor.generate_key
    File.write(@encrypted_file, encrypt_v1(marked, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: marked, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.upgrade_file(@encrypted_file) }

    assert_match(/Upgraded .* \(HKDF-SHA256 key derivation\)/, err)
    refute_match(/scrypt/, err)
  end

  def test_upgrade_notice_names_scrypt_for_other_keys
    File.write(@encrypted_file, encrypt_v1(STRONG_KEY, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { commands.upgrade_file(@encrypted_file) }

    assert_match(/Upgraded .* \(scrypt key derivation\)/, err)
  end

  def test_edit_with_changes_upgrade_notice_names_hkdf_for_a_keygen_key
    marked = Dotenvcrypt::Core::Encryptor.generate_key
    File.write(@encrypted_file, encrypt_v1(marked, "A=1\n"))
    commands = Dotenvcrypt::CLI::Commands.new(key: marked, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = with_editor(appending: "B=2") { capture_io { commands.edit_file(@encrypted_file) } }

    assert_match(/Upgraded .* \(HKDF-SHA256 key derivation\)/, err)
  end

  def test_rekey_from_v1_notice_names_the_new_keys_kdf
    File.write(@encrypted_file, encrypt_v1(STRONG_KEY, "A=1\n"))
    strong = Dotenvcrypt::CLI::Commands.new(key: STRONG_KEY, scrypt_params: TEST_SCRYPT_PARAMS)

    _out, err = capture_io { strong.rekey_file(@encrypted_file, Dotenvcrypt::Core::Encryptor.generate_key) }

    assert_match(/Upgraded .* \(HKDF-SHA256 key derivation\)/, err)
  end

  private

  def kdf_id_of(encrypted)
    encrypted.strip.delete_prefix("dotenvcrypt:v2:").unpack1("m0").getbyte(0)
  end

  def encrypt_with(key, plaintext)
    Dotenvcrypt::Core::Encryptor.new(key, scrypt_params: TEST_SCRYPT_PARAMS).encrypt(plaintext)
  end

  # Writes the legacy v1 format, which the library no longer writes:
  # base64(iv || tag || ciphertext) under SHA-256(key).
  def encrypt_v1(key, plaintext)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = OpenSSL::Digest::SHA256.digest(key)
    iv = cipher.random_iv
    ciphertext = cipher.update(plaintext) + cipher.final
    [iv + cipher.auth_tag + ciphertext].pack("m0")
  end

  def run_executable(env, *args)
    sandbox = { "HOME" => @temp_dir, "XDG_CONFIG_HOME" => @temp_dir, "DOTENVCRYPT_KEY" => nil,
                "DOTENVCRYPT_NEW_KEY" => nil }
    Open3.capture3(sandbox.merge(env), RbConfig.ruby, "-I", LIB_DIR, EXECUTABLE, *args,
                   chdir: @temp_dir, stdin_data: "")
  end

  def with_editor(appending: nil)
    editor = File.join(@temp_dir, "editor")
    script = appending ? "printf '%s\\n' '#{appending}' >> \"$1\"" : "true"
    File.write(editor, "#!/bin/sh\n#{script}\n")
    File.chmod(0o700, editor)

    previous = ENV["EDITOR"]
    ENV["EDITOR"] = editor
    yield
  ensure
    ENV["EDITOR"] = previous
  end

  def assert_exit_with_code(code)
    # Minitest doesn't have built-in exit code testing
    # We'll verify the method calls exit(1) by checking if it raises SystemExit
    error = assert_raises(SystemExit) do
      yield
    end

    assert_equal code, error.status
  end
end
