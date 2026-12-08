# frozen_string_literal: true

module Dotenvcrypt
  module Core
    class EncryptionError < StandardError; end
    class DecryptionError < StandardError; end
    class InvalidFormatError < DecryptionError; end
    class UnsupportedVersionError < InvalidFormatError; end

    # Encrypts and decrypts .env contents with AES-256-GCM.
    #
    # Two on-disk formats exist; docs/format.md has the byte layout.
    #
    # v1 (read only): base64(iv || tag || ciphertext), key = SHA-256(key string).
    # A single hash makes a passphrase-derived key cheap to guess offline.
    #
    # v2 (written by #encrypt): "dotenvcrypt:v2:" followed by
    # base64(header || iv || tag || ciphertext). The header carries the scrypt
    # parameters and a random salt, and the key is scrypt(key string). The
    # prefix and header are GCM associated data, so altering either fails
    # authentication.
    class Encryptor
      FORMAT_MARKER = 'dotenvcrypt:'
      V2_PREFIX = "#{FORMAT_MARKER}v2:"
      VERSION_PATTERN = /\A#{Regexp.escape(FORMAT_MARKER)}v(\d+):/.freeze

      KDF_SCRYPT = 1

      # N = 2**16, r = 8, p = 1 uses 64 MiB. Kept modest because decrypt runs
      # on every shell startup in the documented setup; the parameters are
      # stored per file, so they can be raised later without breaking old files.
      DEFAULT_SCRYPT_PARAMS = { log2_n: 16, r: 8, p: 1 }.freeze

      # Upper bounds on header-supplied scrypt parameters. The header is used
      # before it can be authenticated, so without a cap a crafted file could
      # make decrypt allocate unbounded memory or run for an unbounded time.
      MAX_LOG2_N = 20
      MAX_R = 32
      MAX_P = 16
      MAX_SCRYPT_MEMORY = 1024 * 1024 * 1024
      # Caps p * r * N, which sets the CPU time, so a crafted header cannot
      # stall every shell startup either. 16x the default work, and it keeps
      # log2 N = 20, r = 8, p = 1 legal.
      MAX_SCRYPT_WORK = 2**23

      SALT_SIZE = 16
      IV_SIZE = 12
      AUTH_TAG_SIZE = 16
      KEY_SIZE = 32

      # kdf id, log2(N), r, p (one unsigned byte each), then the salt.
      V2_HEADER_SIZE = 4 + SALT_SIZE

      GENERATED_KEY_BYTES = 32

      # Below this length a key is treated as weak by .weak_key?: 32 random
      # characters from even a small alphabet are beyond offline guessing.
      MIN_STRONG_KEY_LENGTH = 32

      # A random 256-bit key to use instead of a passphrase. Hex, so it has no
      # characters that a shell quotes or a terminal treats as a word break.
      def self.generate_key
        OpenSSL::Random.random_bytes(GENERATED_KEY_BYTES).unpack1('H*')
      end

      # Whether a key looks guessable: short, or containing whitespace, which
      # marks a passphrase of words. A guessable key can be attacked offline
      # from the encrypted file however slow the key derivation is. Any long
      # key without whitespace passes, so random keys from other generators
      # are not flagged; this is a heuristic, not a strength measure.
      def self.weak_key?(key)
        text = key.to_s
        text.length < MIN_STRONG_KEY_LENGTH || text.match?(/\s/)
      end

      # The format version of an encrypted payload: 1 for unmarked (legacy)
      # data, otherwise the number after "dotenvcrypt:v". Does not validate the
      # rest of the payload.
      def self.format_version(encoded_data)
        text = encoded_data.to_s.strip
        return 1 unless text.start_with?(FORMAT_MARKER)

        match = text.match(VERSION_PATTERN)
        raise InvalidFormatError, 'File has a dotenvcrypt marker but no format version' unless match

        Integer(match[1], 10)
      end

      # scrypt_params sets the cost #encrypt writes into new files; decrypt
      # always uses the parameters stored in the file. Lower values exist for
      # tests and are not meant for real files.
      def initialize(encryption_key, scrypt_params: DEFAULT_SCRYPT_PARAMS)
        params = { log2_n: scrypt_params[:log2_n], r: scrypt_params[:r], p: scrypt_params[:p] }
        unless scrypt_params_in_range?(params)
          raise ArgumentError,
                "scrypt parameters out of range (log2 N=#{params[:log2_n]}, r=#{params[:r]}, p=#{params[:p]})"
        end

        @encryption_key = encryption_key
        @scrypt_params = params.freeze
      end

      # Encrypt data in the current (v2) format.
      def encrypt(data)
        raise EncryptionError, 'Encryption key is empty' if encryption_key.nil? || encryption_key.empty?

        params = scrypt_params
        salt = OpenSSL::Random.random_bytes(SALT_SIZE)
        header = [KDF_SCRYPT, params[:log2_n], params[:r], params[:p]].pack('C4') + salt

        cipher = OpenSSL::Cipher.new('aes-256-gcm')
        cipher.encrypt
        cipher.key = scrypt(salt, params)
        iv = cipher.random_iv
        cipher.auth_data = V2_PREFIX + header

        ciphertext = cipher.update(data) + cipher.final

        V2_PREFIX + [header + iv + cipher.auth_tag + ciphertext].pack('m0')
      end

      # Decrypt a v1 or v2 payload.
      def decrypt(encoded_data)
        version = self.class.format_version(encoded_data)

        case version
        when 1 then decrypt_v1(encoded_data)
        when 2 then decrypt_v2(encoded_data.strip)
        else
          raise UnsupportedVersionError,
                "Unsupported file format v#{version}: this dotenvcrypt reads v1 and v2. " \
                'Upgrade dotenvcrypt to read this file'
        end
      end

      # Decrypt a v1 or v2 payload with this key and encrypt the plaintext again
      # in the current format under new_key. The plaintext exists only in
      # memory. Refuses an empty new key, and the current key, because
      # rotating to the same key would look like a rotation and change nothing.
      def reencrypt(encoded_data, new_key)
        raise EncryptionError, 'New key is empty' if new_key.nil? || new_key.empty?
        raise EncryptionError, 'New key is the same as the current key' if new_key == encryption_key

        plaintext = decrypt(encoded_data)
        self.class.new(new_key, scrypt_params: scrypt_params).encrypt(plaintext)
      end

      # Decrypt a payload and encrypt it again in the current format under the
      # same key, with a fresh salt and IV. The plaintext exists only in memory.
      def upgrade(encoded_data)
        encrypt(decrypt(encoded_data))
      end

      private

      attr_reader :encryption_key, :scrypt_params

      def decrypt_v1(encoded_data)
        data = decode_base64(encoded_data)

        iv = data[0...IV_SIZE]
        auth_tag = data[IV_SIZE...(IV_SIZE + AUTH_TAG_SIZE)]
        encrypted_data = data[(IV_SIZE + AUTH_TAG_SIZE)..-1]

        cipher = OpenSSL::Cipher.new('aes-256-gcm')
        cipher.decrypt
        cipher.key = OpenSSL::Digest::SHA256.digest(encryption_key)
        cipher.iv = iv
        cipher.auth_tag = auth_tag

        cipher.update(encrypted_data) + cipher.final
      rescue OpenSSL::Cipher::CipherError
        raise DecryptionError, 'Invalid key, corrupted file, or tampering detected'
      end

      def decrypt_v2(text)
        data = decode_base64(text.delete_prefix(V2_PREFIX))

        if data.bytesize < V2_HEADER_SIZE + IV_SIZE + AUTH_TAG_SIZE
          raise InvalidFormatError, 'Malformed v2 file: too short'
        end

        header = data.byteslice(0, V2_HEADER_SIZE)
        kdf_id, log2_n, r, p = header.unpack('C4')
        salt = header.byteslice(4, SALT_SIZE)
        unless kdf_id == KDF_SCRYPT
          raise InvalidFormatError, "Malformed v2 file: unknown key derivation function id #{kdf_id}"
        end

        params = { log2_n: log2_n, r: r, p: p }
        unless scrypt_params_in_range?(params)
          raise InvalidFormatError,
                "Malformed v2 file: scrypt parameters out of range (log2 N=#{log2_n}, r=#{r}, p=#{p})"
        end

        iv = data.byteslice(V2_HEADER_SIZE, IV_SIZE)
        auth_tag = data.byteslice(V2_HEADER_SIZE + IV_SIZE, AUTH_TAG_SIZE)
        ciphertext = data.byteslice((V2_HEADER_SIZE + IV_SIZE + AUTH_TAG_SIZE)..-1)

        cipher = OpenSSL::Cipher.new('aes-256-gcm')
        cipher.decrypt
        cipher.key = scrypt(salt, params)
        cipher.iv = iv
        cipher.auth_tag = auth_tag
        cipher.auth_data = V2_PREFIX + header

        cipher.update(ciphertext) + cipher.final
      rescue OpenSSL::Cipher::CipherError
        raise DecryptionError, 'Invalid key, corrupted file, or tampering detected'
      end

      def scrypt_params_in_range?(params)
        log2_n, r, p = params.values_at(:log2_n, :r, :p)
        return false unless [log2_n, r, p].all? { |value| value.is_a?(Integer) }

        log2_n.between?(1, MAX_LOG2_N) &&
          r.between?(1, MAX_R) &&
          p.between?(1, MAX_P) &&
          128 * r * (2**log2_n) <= MAX_SCRYPT_MEMORY &&
          p * r * (2**log2_n) <= MAX_SCRYPT_WORK
      end

      def scrypt(salt, params)
        OpenSSL::KDF.scrypt(
          encryption_key,
          salt: salt,
          N: 2**params[:log2_n],
          r: params[:r],
          p: params[:p],
          length: KEY_SIZE
        )
      end

      def decode_base64(text)
        text.unpack1('m0')
      rescue ArgumentError
        raise InvalidFormatError, 'File is not in valid base64 format'
      end
    end
  end
end
