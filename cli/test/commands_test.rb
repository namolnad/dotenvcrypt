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
    @commands = Dotenvcrypt::CLI::Commands.new(key: @key)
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
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key)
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
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key)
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
    encryptor1 = Dotenvcrypt::Core::Encryptor.new("correct-key")
    File.write(@encrypted_file, encryptor1.encrypt(File.read(@unencrypted_file)))

    # Try to decrypt with wrong key
    wrong_commands = Dotenvcrypt::CLI::Commands.new(key: "wrong-key")

    assert_exit_with_code(1) do
      capture_io do
        wrong_commands.decrypt_file(@encrypted_file)
      end
    end
  end

  def test_edit_file_updates_encrypted_file
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key)
    File.write(@encrypted_file, encryptor.encrypt("A=1\n"))

    out, err = with_editor(appending: "B=2") { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_equal "A=1\nB=2\n", encryptor.decrypt(File.read(@encrypted_file))
    assert_match(/Encrypted and saved/, out)
    refute_match(/Upgraded/, err)
  end

  def test_edit_file_leaves_unchanged_v2_file_untouched
    encryptor = Dotenvcrypt::Core::Encryptor.new(@key)
    original = encryptor.encrypt("A=1\n")
    File.write(@encrypted_file, original)

    _out, err = with_editor { capture_io { @commands.edit_file(@encrypted_file) } }

    assert_equal original, File.read(@encrypted_file)
    refute_match(/Upgraded/, err)
  end

  def test_edit_file_migrates_unchanged_v1_file_to_v2
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY)

    _out, err = with_editor { capture_io { commands.edit_file(@encrypted_file) } }

    migrated = File.read(@encrypted_file)
    assert_equal 2, Dotenvcrypt::Core::Encryptor.format_version(migrated)
    assert_equal FIXTURE_PLAINTEXT, Dotenvcrypt::Core::Encryptor.new(V1_FIXTURE_KEY).decrypt(migrated)
    assert_match(/Upgraded .* from format v1 to v2/, err)
  end

  def test_edit_file_migrates_edited_v1_file_to_v2
    FileUtils.cp(V1_FIXTURE, @encrypted_file)
    commands = Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY)

    _out, err = with_editor(appending: "NEW=1") { capture_io { commands.edit_file(@encrypted_file) } }

    migrated = File.read(@encrypted_file)
    assert_equal 2, Dotenvcrypt::Core::Encryptor.format_version(migrated)
    assert_equal FIXTURE_PLAINTEXT + "NEW=1\n", Dotenvcrypt::Core::Encryptor.new(V1_FIXTURE_KEY).decrypt(migrated)
    assert_match(/Upgraded/, err)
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
      Dotenvcrypt::CLI::Commands.new(key: V1_FIXTURE_KEY).decrypt_file(V1_FIXTURE)
    end

    assert_equal FIXTURE_PLAINTEXT, out
  end

  def test_decrypt_file_errors_go_to_stderr_not_stdout
    File.write(@encrypted_file, Dotenvcrypt::Core::Encryptor.new("correct-key").encrypt("A=1"))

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

    assert_match(/\A[0-9a-f]{64}\n\z/, first)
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
    assert_match(/\A[0-9a-f]{64}\n\z/, out)
  end

  private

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
