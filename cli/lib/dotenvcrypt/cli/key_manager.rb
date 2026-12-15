# frozen_string_literal: true

require 'tty-prompt'

module Dotenvcrypt
  module CLI
    class NewKeyError < StandardError; end

    class KeyManager
      # Determine config directory following XDG Base Directory Specification
      CONFIG_HOME = ENV['XDG_CONFIG_HOME'] || "#{ENV['HOME']}/.config"
      CONFIG_DIR = "#{CONFIG_HOME}/dotenvcrypt".freeze

      # Check multiple locations in order of preference
      ENCRYPTION_KEY_LOCATIONS = [
        "#{Dir.pwd}/.dotenvcrypt.key",             # Project-specific key (current directory)
        "#{CONFIG_DIR}/secret.key",                # XDG standard location
        "#{ENV['HOME']}/.dotenvcrypt.key"          # Legacy location (for backward compatibility)
      ].freeze

      def self.fetch_key(cli_key = nil)
        return cli_key if cli_key && !cli_key.empty?
        return ENV['DOTENVCRYPT_KEY'] if ENV['DOTENVCRYPT_KEY'] && !ENV['DOTENVCRYPT_KEY'].empty?

        ENCRYPTION_KEY_LOCATIONS.each do |key_file|
          return File.read(key_file).strip if File.exist?(key_file)
        end

        TTY::Prompt.new.ask("Enter encryption key:", echo: false)
      end

      # The key `rekey` switches to: from a file, then DOTENVCRYPT_NEW_KEY,
      # then a prompt that asks twice. Deliberately not accepted as a plain
      # argument, where it would show in the process list and shell history.
      def self.fetch_new_key(new_key_file = nil, prompt: nil)
        if new_key_file
          raise NewKeyError, "New key file not found: #{new_key_file}" unless File.file?(new_key_file)

          return File.read(new_key_file).strip
        end

        env_key = ENV['DOTENVCRYPT_NEW_KEY']
        return env_key if env_key && !env_key.empty?

        prompt ||= TTY::Prompt.new
        first = prompt.ask("Enter new encryption key:", echo: false).to_s
        second = prompt.ask("Enter new encryption key again:", echo: false).to_s
        raise NewKeyError, "The new keys entered do not match" unless first == second

        first
      end
    end
  end
end
