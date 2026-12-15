# frozen_string_literal: true

require 'securerandom'
require 'tempfile'

module Dotenvcrypt
  module CLI
    class Commands
      CURRENT_FORMAT_VERSION = 2

      KDF_NAMES = {
        Dotenvcrypt::Core::Encryptor::KDF_SCRYPT => 'scrypt',
        Dotenvcrypt::Core::Encryptor::KDF_HKDF_SHA256 => 'HKDF-SHA256'
      }.freeze

      # Print a new random key. Needs no existing key, so it is a class method.
      def self.keygen
        puts Dotenvcrypt::Core::Encryptor.generate_key
      end

      # scrypt_params is the cost written into new files; tests lower it.
      def initialize(key:, scrypt_params: Dotenvcrypt::Core::Encryptor::DEFAULT_SCRYPT_PARAMS)
        @key = key
        @encryptor = Dotenvcrypt::Core::Encryptor.new(key, scrypt_params: scrypt_params)
      end

      # Encrypt an existing `.env` file
      def encrypt_file(unencrypted_file, encrypted_file)
        fail_with("File not found: #{unencrypted_file}") unless File.exist?(unencrypted_file)

        warn_about_key(@key)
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

      # Edit decrypted env, then re-encrypt. An unchanged file is left exactly
      # as it was, even in the legacy format: upgrading makes it unreadable to
      # dotenvcrypt before 0.8.0, so that is left to an explicit `upgrade`.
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

          if updated_content == original_content
            puts "No changes; #{encrypted_file} left as it was"
            warn_legacy_format(encrypted_file) if legacy
          else
            warn_about_key(@key, rotate_advice: !history_notice_due?(legacy))
            written = @encryptor.encrypt(updated_content)
            atomic_write(encrypted_file, written)
            warn_upgraded(encrypted_file, old_key: @key, written: written) if legacy
            puts "🔒 Encrypted and saved #{encrypted_file}"
          end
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

      # Re-encrypt a legacy (v1) file in the current format under the same
      # key. The plaintext stays in memory and the file is replaced in one
      # rename, so it is never left half written.
      def upgrade_file(encrypted_file)
        fail_with("File not found: #{encrypted_file}") unless File.exist?(encrypted_file)

        encrypted_content = File.read(encrypted_file)
        if Dotenvcrypt::Core::Encryptor.format_version(encrypted_content) == CURRENT_FORMAT_VERSION
          puts "#{encrypted_file} is already in the current format (v#{CURRENT_FORMAT_VERSION}); nothing to do"
          return
        end

        upgraded = @encryptor.upgrade(encrypted_content)
        warn_about_key(@key, rotate_advice: !history_notice_due?(true))
        atomic_write(encrypted_file, upgraded)
        warn_upgraded(encrypted_file, old_key: @key, written: upgraded)
      rescue Dotenvcrypt::Core::InvalidFormatError => e
        fail_with(e.message)
      rescue Dotenvcrypt::Core::DecryptionError => e
        fail_with("Decryption failed: #{e.message}")
      rescue Dotenvcrypt::Core::EncryptionError => e
        fail_with("Encryption failed: #{e.message}")
      end

      # Decrypt with the current key and re-encrypt under new_key, in the
      # current format. The plaintext stays in memory and the file is replaced
      # in one rename. Nothing names the key in the output.
      def rekey_file(encrypted_file, new_key)
        fail_with("File not found: #{encrypted_file}") unless File.exist?(encrypted_file)

        encrypted_content = File.read(encrypted_file)
        legacy = Dotenvcrypt::Core::Encryptor.format_version(encrypted_content) == 1
        rekeyed = @encryptor.reencrypt(encrypted_content, new_key)
        warn_about_key(new_key, rotate_advice: !history_notice_due?(legacy))
        atomic_write(encrypted_file, rekeyed)

        warn_upgraded(encrypted_file, old_key: @key, written: rekeyed) if legacy
        puts "🔑 Re-encrypted #{encrypted_file} with the new key. The old key no longer opens it."
      rescue Dotenvcrypt::Core::InvalidFormatError => e
        fail_with(e.message)
      rescue Dotenvcrypt::Core::DecryptionError => e
        fail_with("Decryption with the current key failed: #{e.message}")
      rescue Dotenvcrypt::Core::EncryptionError => e
        fail_with("Re-encryption failed: #{e.message}")
      end

      private

      # Replace path's contents in one rename, so a crash or full disk leaves
      # either the old file or the new one, never a partial one. A symlink is
      # followed and its target replaced, so the link itself survives. The
      # temporary file is created 0600 and given the original file's mode.
      def atomic_write(path, data)
        target = File.realpath(path)
        mode = File.stat(target).mode & 0o7777
        temp_path = File.join(File.dirname(target), ".#{File.basename(target)}.#{SecureRandom.hex(8)}.tmp")

        File.open(temp_path, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
          file.write(data)
          file.flush
          file.fsync
        end
        File.chmod(mode, temp_path)
        File.rename(temp_path, target)
        fsync_directory(File.dirname(target))
      ensure
        File.unlink(temp_path) if temp_path && File.exist?(temp_path)
      end

      # Makes the rename itself durable. Some platforms and filesystems cannot
      # fsync a directory; there the rename is still atomic, only not forced
      # to disk, so those errors are ignored.
      def fsync_directory(dir)
        File.open(dir, File::RDONLY, &:fsync)
      rescue Errno::EINVAL, Errno::EISDIR, Errno::EBADF, Errno::EACCES, Errno::ENOTSUP
      end

      # Warnings about the key a file is about to be encrypted under. Never
      # called on decrypt, which runs in every new shell in the documented
      # setup.
      def warn_about_key(key, rotate_advice: true)
        warn_if_malformed_marked_key(key)
        warn_if_weak_key(key, rotate_advice: rotate_advice)
      end

      # A key with keygen's prefix but not its shape is encrypted with scrypt,
      # not the fast derivation; most likely it was truncated or mistyped when
      # copied. Warned once per command.
      def warn_if_malformed_marked_key(key)
        return unless Dotenvcrypt::Core::Encryptor.malformed_marked_key?(key)
        return if @warned_malformed_key

        @warned_malformed_key = true
        warn '⚠️  This key starts with `dck1_` but is not a valid `dotenvcrypt keygen` key ' \
             '(that is `dck1_` and 64 hex digits). It is encrypted with the slower scrypt derivation ' \
             'instead. Check that it was copied in full.'
      end

      # Warned once per command. rotate_advice is false when the older-copies
      # notice will follow in the same command, so the advice to rotate the
      # secrets inside prints once.
      def warn_if_weak_key(key, rotate_advice: true)
        return unless Dotenvcrypt::Core::Encryptor.weak_key?(key)
        return if @warned_weak_key

        @warned_weak_key = true
        message = '⚠️  This key looks weak (shorter than 32 characters, or a passphrase with spaces). ' \
                  'Anyone with the encrypted file can guess at it offline. Generate a random key with ' \
                  '`dotenvcrypt keygen` and switch to it with `dotenvcrypt rekey`.'
        if rotate_advice
          message += "\n   rekey protects new copies only: if this file was ever public, also rotate the " \
                     'secrets inside it (API keys, passwords), not only the key.'
        end
        warn message
      end

      # Whether warn_upgraded will print the older-copies notice: a v1 file is
      # being upgraded and the current key, which protected it, looks weak.
      def history_notice_due?(legacy)
        legacy && Dotenvcrypt::Core::Encryptor.weak_key?(@key)
      end

      def warn_legacy_format(encrypted_file)
        warn "ℹ️  #{encrypted_file} is in the legacy v1 format, whose key derivation is weak. " \
             "Run `dotenvcrypt upgrade #{encrypted_file}` to move it to v2; " \
             'after that it needs dotenvcrypt 0.8.0 or later to read.'
      end

      # old_key is the key that protected the v1 copies. Upgrading protects only
      # the new copy, so when that key is guessable the copies already out
      # there still are. A strong key gets no notice: v1 under a random key is
      # not guessable either. written is the payload just written; the KDF it
      # names is read from its header, so the notice matches the file.
      def warn_upgraded(encrypted_file, old_key:, written:)
        warn "⬆️  Upgraded #{encrypted_file} from format v1 to v2 (#{kdf_name(written)} key derivation). " \
             'dotenvcrypt versions before 0.8.0 cannot read v2 files.'
        return unless Dotenvcrypt::Core::Encryptor.weak_key?(old_key)

        warn "⚠️  Older copies of #{encrypted_file} (Git history, forks, anywhere it was published) are " \
             "still v1 and open with the key that protected them, guessed at hash speed.\n" \
             '   If it was ever public, rotate the secrets inside it (API keys, passwords), not only the key.'
      end

      def kdf_name(encoded_data)
        id = Dotenvcrypt::Core::Encryptor.kdf_id(encoded_data)
        KDF_NAMES.fetch(id) { "KDF id #{id}" }
      end

      def fail_with(message)
        warn "❌ #{message}"
        exit(1)
      end
    end
  end
end
