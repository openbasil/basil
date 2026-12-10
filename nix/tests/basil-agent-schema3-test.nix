# SPDX-FileCopyrightText: 2026 OpenBasil Contributors
#
# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  basil,
  nixosSystem,
}:

let
  inherit (pkgs) lib;
  system = pkgs.stdenv.hostPlatform.system;

  fixture = {
    system.stateVersion = "25.11";

    services.basil = {
      enable = true;
      bundle = "/var/lib/basil/bundle.sealed";

      catalog = {
        backends.bao = {
          implementation = {
            kind = "vault";
            engines = [ "kv2" ];
          };
          addr = "https://127.0.0.1:8200";
        };
        keys."demo.value" = {
          class = "value";
          backend = "bao";
          engine = "kv2";
          path = "secret/data/demo/value";
          writable = false;
          missing = "warn";
          description = "Schema-3 module evaluation fixture.";
        };
      };

      policy = {
        unixSubjects.operator-root.user = "root";
        unixSubjects.operator-wheel.group = "wheel";
        # A declared subject is written to policy.json in the agent's
        # domain/match shape; breakGlass is written only when true.
        subjects.svc-web = {
          domain = "host-process";
          breakGlass = true;
          match.all = [
            { "process.uid" = 9001; }
            { "process.gid.supplementary" = 9001; }
          ];
        };
        rules = [
          {
            id = "root-read-demo";
            subjects = [ "operator-root" ];
            action = [ "op:get" ];
            target = [ "demo.value" ];
          }
        ];
      };

      settings.package = basil;
    };
  };

  evaluated = nixosSystem {
    inherit system;
    modules = [
      ../basil-agent.nix
      fixture
    ];
  };
  inherit (evaluated) config;

  catalogFile = config.environment.etc."basil/catalog.json".source;
  policyFile = config.environment.etc."basil/policy.json".source;
  # The generated agent TOML of an evaluated system, with the store context of
  # ExecStart so the test script depends on it.
  agentConfigFile =
    evaluatedConfig:
    let
      execStart = evaluatedConfig.systemd.services.basil-agent.serviceConfig.ExecStart;
      configMatch = builtins.match ".* --config ([^ ]+)" execStart;
    in
    assert configMatch != null;
    builtins.appendContext (lib.head configMatch) (builtins.getContext execStart);
  configFile = agentConfigFile config;

  # Every [invocation] knob set away from its default; invocation.enable stays
  # false, so no broker identity is needed.
  tuned = nixosSystem {
    inherit system;
    modules = [
      ../basil-agent.nix
      fixture
      {
        services.basil.settings.invocation = {
          requireChallenge = true;
          runQuotaBucketsPerRule = 128;
          challenge = {
            trackedPartitions = 32;
            globalRate = {
              burst = 100;
              refillPerSec = 10;
            };
            # A zero refill must survive rendering.
            perJktRate = {
              burst = 4;
              refillPerSec = 0;
            };
            # The unset refillPerSec keeps its per-field default (16).
            perSourceRate.burst = 20;
          };
        };
      }
    ];
  };
  tunedConfigFile = agentConfigFile tuned.config;

  # True when the module rejects the given settings.invocation at evaluation.
  rejectsInvocation =
    invocation:
    !(builtins.tryEval (
      builtins.deepSeq
        (nixosSystem {
          inherit system;
          modules = [
            ../basil-agent.nix
            fixture
            { services.basil.settings.invocation = invocation; }
          ];
        }).config.services.basil.settings.invocation
        true
    )).success;

  expectedCatalog = pkgs.writeText "expected-basil-catalog.json" (
    builtins.toJSON {
      schema = "catalog";
      backends.bao = {
        kind = "vault";
        addr = "https://127.0.0.1:8200";
        engines = [ "kv2" ];
        capabilities = [ ];
        mintKeyTypes = [ ];
        requires = [ ];
      };
      keys."demo.value" = {
        class = "value";
        backend = "bao";
        engine = "kv2";
        path = "secret/data/demo/value";
        writable = false;
        missing = "warn";
        labels = [ ];
        description = "Schema-3 module evaluation fixture.";
      };
    }
  );
  expectedPolicy = pkgs.writeText "expected-basil-policy.json" (
    builtins.toJSON {
      schema = "policy";
      subjects = {
        operator-root = {
          domain = "host-process";
          match.all = [ { "process.uid" = 0; } ];
        };
        operator-wheel = {
          domain = "host-process";
          match.all = [ { "process.gid.supplementary" = config.users.groups.wheel.gid; } ];
        };
        svc-web = {
          domain = "host-process";
          breakGlass = true;
          match.all = [
            { "process.uid" = 9001; }
            { "process.gid.supplementary" = 9001; }
          ];
        };
      };
      roles = { };
      rules = [
        {
          id = "root-read-demo";
          subjects = [ "operator-root" ];
          action = [ "op:get" ];
          target = [ "demo.value" ];
        }
      ];
      config = {
        names = {
          users."0" = "root";
          groups.${toString config.users.groups.wheel.gid} = "wheel";
        };
        memberships = { };
      };
    }
  );

  legacyCatalog = builtins.tryEval (
    (nixosSystem {
      inherit system;
      modules = [
        ../basil-agent.nix
        fixture
        { services.basil.catalog.schemaVersion = 1; }
      ];
    }).config.system.build.toplevel.drvPath
  );
  # The removed principal-array subject form is an evaluation error.
  principalArraySubject = builtins.tryEval (
    builtins.deepSeq
      (nixosSystem {
        inherit system;
        modules = [
          ../basil-agent.nix
          fixture
          { services.basil.policy.subjects.legacy.allOf = [ { unix.uid = 0; } ]; }
        ];
      }).config.services.basil.policy.subjects
      true
  );
  legacyPolicy = builtins.tryEval (
    (nixosSystem {
      inherit system;
      modules = [
        ../basil-agent.nix
        fixture
        { services.basil.policy.schemaVersion = 2; }
      ];
    }).config.system.build.toplevel.drvPath
  );
in
assert
  config.systemd.services.basil-agent.reloadTriggers == [
    catalogFile
    policyFile
  ];
assert config.systemd.services.basil-agent.serviceConfig.ProtectSystem == "strict";
assert config.systemd.services.basil-agent.serviceConfig.StateDirectoryMode == "0700";
assert !builtins.hasAttr "basil/bundle.sealed" config.environment.etc;
assert !legacyCatalog.success;
assert !legacyPolicy.success;
assert !principalArraySubject.success;
assert !(rejectsInvocation { requireChallenge = true; });
assert rejectsInvocation { challenge.globalRate.burst = 0; };
assert rejectsInvocation { challenge.perJktRate.refillPerSec = -1; };
assert rejectsInvocation { challenge.trackedPartitions = 0; };
assert rejectsInvocation { challenge.trackedPartitions = 1000001; };
assert rejectsInvocation { challenge.capacity = 1000001; };
assert rejectsInvocation { runQuotaBucketsPerRule = 0; };
assert rejectsInvocation { runQuotaBucketsPerRule = 1000001; };
pkgs.runCommand "basil-agent-schema3-test"
  {
    nativeBuildInputs = [
      basil
      pkgs.diffutils
      pkgs.gnugrep
      pkgs.jq
    ];
  }
  ''
    cmp ${catalogFile} ${expectedCatalog}
    cmp ${policyFile} ${expectedPolicy}

    grep -Fqx 'schema = "agent"' ${configFile}
    grep -Fqx 'schemaVersion = 3' ${configFile}
    grep -Fqx '[import]' ${configFile}
    grep -Fqx 'catalog = "/etc/basil/catalog.json"' ${configFile}
    grep -Fqx 'policy = "/etc/basil/policy.json"' ${configFile}
    grep -Fqx 'bundle = "/var/lib/basil/bundle.sealed"' ${configFile}

    # Exit 0 when the TOML file $1 has the exact line $3 inside the table whose
    # header line is exactly $2 (not in a sub-table).
    section_has() {
      if ! awk -v header="$2" -v line="$3" '
        $0 == header { inside = 1; next }
        /^\[/ { inside = 0 }
        inside && $0 == line { found = 1 }
        END { exit found ? 0 : 1 }
      ' "$1"; then
        echo "$1: [$2] lacks '$3'" >&2
        return 1
      fi
    }

    # Defaults mirror the agent's (assert_challenge_config_defaults in
    # crates/basil-core/src/agent_cli.rs).
    section_has ${configFile} '[invocation]' 'require-challenge = false'
    section_has ${configFile} '[invocation]' 'run-quota-buckets-per-rule = 4096'
    section_has ${configFile} '[invocation.challenge]' 'capacity = 16384'
    section_has ${configFile} '[invocation.challenge]' 'tracked-partitions = 16384'
    section_has ${configFile} '[invocation.challenge.global-rate]' 'burst = 512'
    section_has ${configFile} '[invocation.challenge.global-rate]' 'refill-per-sec = 128'
    section_has ${configFile} '[invocation.challenge.per-jkt-rate]' 'burst = 8'
    section_has ${configFile} '[invocation.challenge.per-jkt-rate]' 'refill-per-sec = 4'
    section_has ${configFile} '[invocation.challenge.per-source-rate]' 'burst = 64'
    section_has ${configFile} '[invocation.challenge.per-source-rate]' 'refill-per-sec = 16'

    section_has ${tunedConfigFile} '[invocation]' 'require-challenge = true'
    section_has ${tunedConfigFile} '[invocation]' 'run-quota-buckets-per-rule = 128'
    section_has ${tunedConfigFile} '[invocation.challenge]' 'capacity = 16384'
    section_has ${tunedConfigFile} '[invocation.challenge]' 'tracked-partitions = 32'
    section_has ${tunedConfigFile} '[invocation.challenge.global-rate]' 'burst = 100'
    section_has ${tunedConfigFile} '[invocation.challenge.global-rate]' 'refill-per-sec = 10'
    section_has ${tunedConfigFile} '[invocation.challenge.per-jkt-rate]' 'burst = 4'
    section_has ${tunedConfigFile} '[invocation.challenge.per-jkt-rate]' 'refill-per-sec = 0'
    section_has ${tunedConfigFile} '[invocation.challenge.per-source-rate]' 'burst = 20'
    section_has ${tunedConfigFile} '[invocation.challenge.per-source-rate]' 'refill-per-sec = 16'

    basil explain --config ${configFile} \
      -o import.catalog=${catalogFile} \
      -o import.policy=${policyFile} \
      --subject operator-root --effective --json >/dev/null

    # The agent's policy loader accepts the declared and the generated group
    # subjects as rendered.
    basil explain --config ${configFile} \
      -o import.catalog=${catalogFile} \
      -o import.policy=${policyFile} \
      --subject svc-web --effective --json >/dev/null
    basil explain --config ${configFile} \
      -o import.catalog=${catalogFile} \
      -o import.policy=${policyFile} \
      --subject operator-wheel --effective --json >/dev/null

    # The real config parser (deny_unknown_fields) accepts every rendered key.
    basil explain --config ${tunedConfigFile} \
      -o import.catalog=${catalogFile} \
      -o import.policy=${policyFile} \
      --subject operator-root --effective --json >/dev/null

    jq 'del(.schema)' ${catalogFile} > catalog-without-schema.json
    if basil explain --config ${configFile} \
      -o import.catalog="$PWD/catalog-without-schema.json" \
      -o import.policy=${policyFile} \
      --subject operator-root --effective --json >/dev/null 2>&1; then
      echo "catalog without the schema discriminator was accepted" >&2
      exit 1
    fi

    jq 'del(.schema) + { schemaVersion: 2 }' ${policyFile} > policy-v2.json
    if basil explain --config ${configFile} \
      -o import.catalog=${catalogFile} \
      -o import.policy="$PWD/policy-v2.json" \
      --subject operator-root --effective --json >/dev/null 2>&1; then
      echo "policy schema version 2 was accepted" >&2
      exit 1
    fi

    touch $out
  ''
