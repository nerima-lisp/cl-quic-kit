{
  description = "Common Lisp QUIC toolkit";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.orgsite.url = "github:nerima-lisp/orgsite/v0.1.0";
  inputs.orgsite.inputs.nixpkgs.follows = "nixpkgs";
  inputs.cl-crypto-kit.url = "github:nerima-lisp/cl-crypto-kit/v0.2.2";
  inputs.cl-tls-kit.url = "github:nerima-lisp/cl-tls-kit/v0.5.2";
  inputs.cl-tls-kit.inputs.cl-crypto-kit.follows = "cl-crypto-kit";

  outputs = { self, nixpkgs, cl-crypto-kit, cl-tls-kit, orgsite }:
    let
      systems = [ "x86_64-linux" "aarch64-darwin" ];
      forEachSystem = f: nixpkgs.lib.genAttrs systems
        (system: f system (import nixpkgs { inherit system; }));
    in {
      checks = forEachSystem (system: pkgs:
        let
          crypto = cl-crypto-kit.packages.${system}.default;
          tls = cl-tls-kit.packages.${system}.default;
        in {
        docs = pkgs.runCommand "cl-quic-kit-docs" {
          nativeBuildInputs = [ orgsite.packages.${system}.default ];
        } ''
          orgsite build ${./docs} "$out"
        '';
        default = pkgs.runCommand "cl-quic-kit-bootstrap-tests" {
          nativeBuildInputs = [
            pkgs.sbcl
            pkgs.caddy
            pkgs.openssl
            pkgs.stdenv.cc
            pkgs.sbclPackages.alexandria
            pkgs.sbclPackages.bordeaux-threads
            pkgs.sbclPackages.global-vars
            pkgs.sbclPackages.trivial-features
            pkgs.sbclPackages.trivial-garbage
          ];
          CL_SOURCE_REGISTRY = "${tls}/share/common-lisp/source//:${crypto}/share/common-lisp/source//:${pkgs.sbclPackages.alexandria}/:${pkgs.sbclPackages.global-vars}/:${pkgs.sbclPackages.trivial-features}/:${pkgs.sbclPackages.trivial-garbage}/:${pkgs.sbclPackages.bordeaux-threads}/";
          src = ./.;
        } ''
          cd "$src"
          export HOME="$TMPDIR"
          export XDG_CACHE_HOME="$TMPDIR/.cache"
          mkdir -p "$XDG_CACHE_HOME"
          ${pkgs.openssl}/bin/openssl ecparam -name prime256v1 -genkey \
            -noout -out "$TMPDIR/self.key"
          ${pkgs.openssl}/bin/openssl req -x509 -new -sha256 \
            -key "$TMPDIR/self.key" -out "$TMPDIR/self.crt" -days 1 \
            -subj '/CN=localhost' \
            -addext 'subjectAltName=DNS:localhost' \
            -addext 'basicConstraints=critical,CA:TRUE' \
            -addext 'keyUsage=critical,keyCertSign,digitalSignature'
          printf '%s\n' \
            '{' \
            '  admin off' \
            '  auto_https off' \
            '  servers {' \
            '    protocols h1 h2 h3' \
            '  }' \
            '}' \
            'localhost:18443 {' \
            '  bind 127.0.0.1' \
            "  tls $TMPDIR/self.crt $TMPDIR/self.key" \
            '  reverse_proxy 127.0.0.1:18080' \
            '}' > "$TMPDIR/Caddyfile"
          ${pkgs.stdenv.cc}/bin/cc -std=c11 -Wall -Wextra -O2 \
            t/udp-proxy.c -o "$TMPDIR/udp-proxy"
          ${pkgs.stdenv.cc}/bin/cc -std=c11 -Wall -Wextra -O2 \
            t/http-receiver.c -o "$TMPDIR/http-receiver"
          cleanup() {
            if [ -n "''${proxy_pid:-}" ]; then
              kill "$proxy_pid" 2>/dev/null || true
              wait "$proxy_pid" 2>/dev/null || true
            fi
            if [ -n "''${caddy_pid:-}" ]; then
              kill "$caddy_pid" 2>/dev/null || true
              wait "$caddy_pid" 2>/dev/null || true
            fi
            if [ -n "''${receiver_pid:-}" ]; then
              kill "$receiver_pid" 2>/dev/null || true
              wait "$receiver_pid" 2>/dev/null || true
            fi
          }
          trap cleanup EXIT HUP INT TERM
          sbcl --script run-tests.lisp
          ${pkgs.caddy}/bin/caddy run --config "$TMPDIR/Caddyfile" \
            --adapter caddyfile > "$TMPDIR/caddy.log" 2>&1 &
          caddy_pid=$!
          attempts=0
          while ! grep -q 'serving initial configuration' "$TMPDIR/caddy.log"; do
            attempts=$((attempts + 1))
            if [ "$attempts" -ge 200 ]; then
              cat "$TMPDIR/caddy.log"
              exit 1
            fi
            if ! kill -0 "$caddy_pid" 2>/dev/null; then
              cat "$TMPDIR/caddy.log"
              exit 1
            fi
            sleep 0.05
          done
          run_post_case() {
            expected="$1"
            port="$2"
            unknown_length="''${3:-0}"
            mutation_mode="''${4:-0}"
            log="$TMPDIR/receiver-$expected-$port-$unknown_length.log"
            "$TMPDIR/http-receiver" "$expected" 18080 > "$log" 2>&1 &
            receiver_pid=$!
            attempts=0
            while ! grep -q 'http-receiver listening' "$log"; do
              attempts=$((attempts + 1))
              if [ "$attempts" -ge 200 ]; then cat "$log"; return 1; fi
              if ! kill -0 "$receiver_pid" 2>/dev/null; then cat "$log"; return 1; fi
              sleep 0.05
            done
            if ! HOME="$TMPDIR" XDG_CACHE_HOME="$XDG_CACHE_HOME" \
              CADDY_ROOT="$TMPDIR/self.crt" QUIC_PORT="$port" \
              QUIC_BODY_SIZE="$expected" \
              QUIC_UNKNOWN_LENGTH="$unknown_length" \
              QUIC_MUTATION_MODE="$mutation_mode" \
              QUIC_MUTATION_LOG="''${mutation_log:-}" \
              sbcl --non-interactive --load t/http3-loopback.lisp; then
              cat "$log" "$TMPDIR/caddy.log"
              return 1
            fi
            wait "$receiver_pid" || return 1
            receiver_pid=
            grep -q "POST length=$expected octets=ok" "$log"
          }
          run_post_case 1048576 18443
          run_post_case 539648 18443 1
          proxy_pid=
          "$TMPDIR/udp-proxy" 18444 18443 1 20 0 > "$TMPDIR/proxy.log" 2>&1 &
          proxy_pid=$!
          attempts=0
          while ! grep -q 'udp-proxy listening' "$TMPDIR/proxy.log"; do
            attempts=$((attempts + 1))
            if [ "$attempts" -ge 200 ]; then
              cat "$TMPDIR/proxy.log"
              exit 1
            fi
            if ! kill -0 "$proxy_pid" 2>/dev/null; then
              cat "$TMPDIR/proxy.log"
              exit 1
            fi
            sleep 0.05
          done
          run_post_case 1048576 18444
          run_post_case 8388608 18443
          run_post_case 8388608 18444
          grep -q 'udp-proxy dropped server packet' "$TMPDIR/proxy.log"
          grep -q 'loss=20% mutate-1rtt=0' "$TMPDIR/proxy.log"
          kill "$proxy_pid" 2>/dev/null || true
          wait "$proxy_pid" 2>/dev/null || true
          proxy_pid=
          for mutation in 1 2 3 4 5 6 7; do
            mutation_port=$((18444 + mutation))
            mutation_log="$TMPDIR/mutation-$mutation.log"
            "$TMPDIR/udp-proxy" "$mutation_port" 18443 0 0 "$mutation" \
              > "$mutation_log" 2>&1 &
            proxy_pid=$!
            attempts=0
            while ! grep -q 'udp-proxy listening' "$mutation_log"; do
              attempts=$((attempts + 1))
              if [ "$attempts" -ge 200 ]; then
                cat "$mutation_log"
                exit 1
              fi
              if ! kill -0 "$proxy_pid" 2>/dev/null; then
                cat "$mutation_log"
                exit 1
              fi
              sleep 0.05
            done
            if ! run_post_case 1048576 "$mutation_port" 0 "$mutation"; then
              cat "$TMPDIR/caddy.log" "$mutation_log"
              exit 1
            fi
            grep -Eq "udp-proxy mutated server 1-rtt packet mode=$mutation \\([0-9]+ bytes\\)" \
              "$mutation_log"
            kill "$proxy_pid" 2>/dev/null || true
            wait "$proxy_pid" 2>/dev/null || true
            proxy_pid=
          done
          # Caddy's Caddyfile does not expose QUIC Retry forcing. The
          # deterministic RFC 9001 Appendix A.4 Retry vector and client restart
          # path are executed by t/protection.lisp loaded from t/run.lisp.
          echo 'Caddy Retry forcing is unavailable in its Caddyfile; RFC 9001 Appendix A.4 vector passed.'
          touch "$out"
        '';
      });

      apps = forEachSystem (system: pkgs:
        let
          crypto = cl-crypto-kit.packages.${system}.default;
          tls = cl-tls-kit.packages.${system}.default;
          test = pkgs.writeShellApplication {
            name = "cl-quic-kit-test";
            runtimeInputs = [ pkgs.sbcl ];
            text = ''
              export CL_SOURCE_REGISTRY="${tls}/share/common-lisp/source//:${crypto}/share/common-lisp/source//:${pkgs.sbclPackages.alexandria}/:${pkgs.sbclPackages.global-vars}/:${pkgs.sbclPackages.trivial-features}/:${pkgs.sbclPackages.trivial-garbage}/:${pkgs.sbclPackages.bordeaux-threads}/"
              exec sbcl --script ${self}/run-tests.lisp
            '';
          };
        in {
          test = { type = "app"; program = "${test}/bin/cl-quic-kit-test"; };
          default = { type = "app"; program = "${test}/bin/cl-quic-kit-test"; };
        });

      devShells = forEachSystem (system: pkgs:
        let
          crypto = cl-crypto-kit.packages.${system}.default;
          tls = cl-tls-kit.packages.${system}.default;
        in {
          default = pkgs.mkShell {
            packages = [
              pkgs.sbcl
              pkgs.openssl
              pkgs.sbclPackages.alexandria
              pkgs.sbclPackages.bordeaux-threads
              pkgs.sbclPackages.global-vars
              pkgs.sbclPackages.trivial-features
              pkgs.sbclPackages.trivial-garbage
            ];
            CL_SOURCE_REGISTRY = "${tls}/share/common-lisp/source//:${crypto}/share/common-lisp/source//:${pkgs.sbclPackages.alexandria}/:${pkgs.sbclPackages.global-vars}/:${pkgs.sbclPackages.trivial-features}/:${pkgs.sbclPackages.trivial-garbage}/:${pkgs.sbclPackages.bordeaux-threads}/";
          };
        });
    };
}
