# frozen_string_literal: true

require 'tempfile'

module Dotenvcrypt
  module CLI
    class Commands
      # Print a new random key. Needs no existing key, so it is a class method.
      def self.keygen
        puts Dotenvcrypt::Core::Encryptor.generate_key
      end

      def initialize(key:)
        @key = key
        @encryptor = Dotenvcrypt::Core::Encryptor.new(key)
      end

      # Encrypt an existing `.env` file
      def encrypt_file(unencrypted_file, encrypted_file)
        fail_with("File not found: #{unencrypted_file}") unless File.exist?(unencrypted_file)

        encrypted_data = @encryptor.encrypt(File.read(unencrypted_file))
        File.write(encrypted_file, encrypted_data)

        puts "🔒 Encrypted #{unencrypted_file} → #{encrypted_file}"
      rescue Dotenvcrypt::Core::EncryptionError => e
        fail_with("Encryption failed: #{e.message}")
      end

      # Decrypt an encrypted `.env` file and print to stdout. Errors go to
      # stderr so that `eval "$(dotenvcrypt decrypt)"` never evaluates them.
      def decrypt_file(encrypted_file)
        fail_with("File not found: #{encrypted_file}") unless File.exist?(encrypted_file)

        decrypted_content = @encryptor.decrypt(File.read(encrypted_file))
        puts decrypted_content
      rescue Dotenvcrypt::Core::InvalidFormatError => e
        fail_with(e.message)
      rescue Dotenvcrypt::Core::DecryptionError => e
        fail_with("Decryption failed: #{e.message}")
      end

      # Edit decrypted env, then re-encrypt. A file still in the legacy format
      # is re-saved in the current one even when the contents are unchanged,
      # so that any edit moves it onto the stronger key derivation.
      def edit_file(encrypted_file)
        fail_with("File not found: #{encrypted_file}") unless File.exist?(encrypted_file)

        temp_file = Tempfile.new('dotenvcrypt')

        begin
          encrypted_content = File.read(encrypted_file)
          legacy = Dotenvcrypt::Core::Encryptor.format_version(encrypted_content) == 1
          original_content = @encryptor.decrypt(encrypted_content)

          File.write(temp_file.path, original_content)

          puts "Waiting for file to be saved. Abort with Ctrl-C."

          system("#{ENV['EDITOR'] || 'vim'} #{temp_file.path}")

          updated_content = File.read(temp_file.path)

          if updated_content != original_content || legacy
            File.write(encrypted_file, @encryptor.encrypt(updated_content))
          end

          if legacy
            warn "⬆️  Upgraded #{encrypted_file} from format v1 to v2 (scrypt key derivation). " \
                 'dotenvcrypt versions before 0.8.0 cannot read v2 files.'
          end

          puts "🔒 Encrypted and saved #{encrypted_file}"
        rescue Dotenvcrypt::Core::InvalidFormatError => e
          fail_with(e.message)
        rescue Dotenvcrypt::Core::DecryptionError => e
          fail_with("Decryption failed: #{e.message}")
        rescue Dotenvcrypt::Core::EncryptionError => e
          fail_with("Encryption failed: #{e.message}")
        ensure
          temp_file.close!
        end
      end

      private

      def fail_with(message)
        warn "❌ #{message}"
        exit(1)
      end
    end
  end
end
