# frozen_string_literal: true

require "test_helper"

class KeyManagerTest < Minitest::Test
  def setup
    @original_env = ENV.to_h.dup
  end

  def teardown
    ENV.clear
    ENV.update(@original_env)
  end

  def test_fetch_key_from_cli_argument
    key = Dotenvcrypt::CLI::KeyManager.fetch_key("cli-provided-key")

    assert_equal "cli-provided-key", key
  end

  def test_fetch_key_from_env_var
    ENV['DOTENVCRYPT_KEY'] = "env-var-key"

    key = Dotenvcrypt::CLI::KeyManager.fetch_key(nil)

    assert_equal "env-var-key", key
  end

  def test_fetch_key_priority_cli_over_env
    ENV['DOTENVCRYPT_KEY'] = "env-key"

    key = Dotenvcrypt::CLI::KeyManager.fetch_key("cli-key")

    assert_equal "cli-key", key
  end

  def test_fetch_key_priority_env_over_file
    skip "Requires file system setup - tested in integration"
  end

  def test_fetch_key_ignores_empty_cli_argument
    ENV['DOTENVCRYPT_KEY'] = "env-key"

    key = Dotenvcrypt::CLI::KeyManager.fetch_key("")

    assert_equal "env-key", key
  end

  def test_fetch_key_ignores_empty_env_var
    skip "Requires file system setup - tested in integration"
  end

  # Answers prompts from a list, in order.
  class ScriptedPrompt
    def initialize(*answers)
      @answers = answers
    end

    def ask(_question, echo:)
      raise "prompt must not echo" unless echo == false

      @answers.shift
    end
  end

  def test_fetch_new_key_from_file_is_stripped_and_beats_env
    ENV['DOTENVCRYPT_NEW_KEY'] = "env-new-key"
    Dir.mktmpdir do |dir|
      path = File.join(dir, "new.key")
      File.write(path, "  file-new-key\n")

      assert_equal "file-new-key", Dotenvcrypt::CLI::KeyManager.fetch_new_key(path, prompt: ScriptedPrompt.new)
    end
  end

  def test_fetch_new_key_missing_file_raises
    assert_raises(Dotenvcrypt::CLI::NewKeyError) do
      Dotenvcrypt::CLI::KeyManager.fetch_new_key("/nonexistent/new.key")
    end
  end

  def test_fetch_new_key_from_env_beats_prompt
    ENV['DOTENVCRYPT_NEW_KEY'] = "env-new-key"

    assert_equal "env-new-key", Dotenvcrypt::CLI::KeyManager.fetch_new_key(nil, prompt: ScriptedPrompt.new)
  end

  def test_fetch_new_key_prompts_twice
    ENV.delete('DOTENVCRYPT_NEW_KEY')

    key = Dotenvcrypt::CLI::KeyManager.fetch_new_key(nil, prompt: ScriptedPrompt.new("typed", "typed"))

    assert_equal "typed", key
  end

  def test_fetch_new_key_mismatched_confirmation_raises
    ENV.delete('DOTENVCRYPT_NEW_KEY')

    error = assert_raises(Dotenvcrypt::CLI::NewKeyError) do
      Dotenvcrypt::CLI::KeyManager.fetch_new_key(nil, prompt: ScriptedPrompt.new("typed", "typo"))
    end
    assert_match(/do not match/, error.message)
  end

  def test_encryption_key_locations_constant_exists
    assert_kind_of Array, Dotenvcrypt::CLI::KeyManager::ENCRYPTION_KEY_LOCATIONS
    refute_empty Dotenvcrypt::CLI::KeyManager::ENCRYPTION_KEY_LOCATIONS
  end
end
