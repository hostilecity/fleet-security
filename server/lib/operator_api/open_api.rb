module OperatorApi
  # The operator API as an OpenAPI 3.1 document (OPS-METRICS #580, ADR 0045, FR-6.14), docs/api/operator/openapi.json, for
  # API explorers and client generators. Written by bin/rails operator_api:openapi; spec/contract/operator_openapi_spec.rb
  # fails when the file is not what this gives, or a route, a schema or a query parameter is missing from it.
  #
  # Read from the code: the paths and methods (the routes), the scope and the request body of each (the controllers'
  # requires_scope and validates_operator_body_with), and every schema (docs/api/operator/schemas/v1, copied in whole).
  # Written here, since no code states it: each operation's name, answer, query parameters and errors (OPERATIONS).
  module OpenApi
    PREFIX = "/api/operator/v1".freeze
    DIALECT = "https://json-schema.org/draft/2020-12/schema".freeze
    HOST_ID = { "name" => "id", "in" => "path", "required" => true, "description" => "The host's id.", "schema" => { "type" => "integer", "format" => "int64", "minimum" => 1 } }.freeze
    CVE_ID = { "name" => "id", "in" => "path", "required" => true, "description" => "The CVE's id, in any case.",
               "schema" => { "type" => "string", "maxLength" => 64 }, "example" => "CVE-2026-1234" }.freeze
    RETRY_AFTER = { "Retry-After" => { "description" => "Seconds to wait.", "schema" => { "type" => "integer" } } }.freeze
    # Any operation's: a query string that cannot be parsed, no usable credential, no scope, too many requests, a fault here.
    COMMON_ERRORS = %w[400 401 403 429 500].freeze
    ERRORS = {
      "400" => "validation_failed: a parameter, the query string or the body is not valid.",
      "401" => "unauthorized: no usable credential.",
      "403" => "scope_required: the credential does not have the scope.",
      "404" => "not_found: no such host, or, for a write, not one of the credential's own.",
      "409" => "The state does not allow it; error.code says which rule.",
      "413" => "payload_too_large: the body is too large.",
      "422" => "invalid_request: a field or parameter the endpoint does not take, or one it needs is missing. For a retirement also hostname_mismatch.",
      "429" => "rate_limited: too many requests, or too many failed authentications from this address.",
      "500" => "internal_error: a fault on the server.",
      "503" => "overloaded: try again after Retry-After."
    }.freeze

    # An operation as written here. response: the answer's schema, or { media type => description } for a document of another
    # standard, which has none here. query: { name => [description, JSON schema] }, required: the names that must be sent.
    Operation = Data.define(:id, :summary, :response, :status, :query, :required, :errors) do
      def initialize(id:, summary:, response:, status: "200", query: {}, required: [], errors: []) = super
    end

    # A route of the API: its method, path and action, with the controller's scope and body schema for it.
    Endpoint = Data.define(:verb, :path, :action, :scope, :body, :write)

    module_function

    def file = OperatorApi.config.schemas_dir.join("../openapi.json").cleanpath

    # The file's text.
    def text = "#{JSON.pretty_generate(document)}\n"

    def document
      {
        "openapi" => "3.1.0",
        "info" => { "title" => "Fleet Security operator API", "version" => "1",
                    "description" => "For tools on your own network: hosts, compliance, findings, packages and CVEs. Generated from the server's routes and " \
                                     "schemas. The contract in words, with every rule, is docs/api/operator/README.md." },
        "jsonSchemaDialect" => DIALECT,
        "servers" => [ { "url" => "https://{host}#{PREFIX}", "description" => "The private agent hostname.",
                         "variables" => { "host" => { "default" => "agent.fleet.example.lan" } } } ],
        "paths" => paths,
        "components" => {
          "securitySchemes" => { "serviceCredential" => { "type" => "http", "scheme" => "bearer",
                                                          "description" => "A service credential (Settings, Service credentials). Each operation lists the scope it needs." } },
          "responses" => ERRORS.to_h { |status, description| [ "error-#{status}", error_response(status, description) ] },
          "schemas" => schema_names.index_with { |name| schema(name) }
        }
      }
    end

    # { "host.response" => ..., ... }: every schema of the contract.
    def schema_names = OperatorApi::Schema.dir.join("v1").glob("*.schema.json").map { |path| path.basename.to_s.delete_suffix(".schema.json") }.sort

    # A schema as a component. A reference in it would be read from this document's root instead of its own, so one is
    # refused here until this knows how to carry it over.
    def schema(name)
      json = JSON.parse(OperatorApi::Schema.dir.join("v1", "#{name}.schema.json").read)
      references = OperatorApi::Schema.unfollowed_keywords(json) & %w[$ref $dynamicRef]
      raise ArgumentError, "#{name}.schema.json uses #{references.join(', ')}, which the OpenAPI document cannot carry over" if references.any?

      json.except("$schema")
    end

    # Every route of the API but the catch-alls for unknown paths.
    def endpoints
      Rails.application.routes.routes.filter_map do |route|
        path, action = route.path.spec.to_s, route.defaults[:action]
        next if !path.start_with?("#{PREFIX}/") || action == "not_found"

        controller = "#{route.defaults[:controller]}_controller".camelize.constantize
        Endpoint.new(verb: route.verb.downcase, path: path.delete_prefix(PREFIX).gsub(/:(\w+)/, '{\1}'), action: "#{controller.controller_name}##{action}",
                     scope: controller.action_scopes.fetch(action), body: controller.body_schemas[action], write: controller.write_actions.include?(action))
      end
    end

    def paths
      endpoints.group_by(&:path).sort.to_h.transform_values { |list| list.to_h { |endpoint| [ endpoint.verb, operation(endpoint, operations.fetch(endpoint.action)) ] } }
    end

    def operation(endpoint, declared)
      errors = (COMMON_ERRORS + declared.errors + (endpoint.write ? %w[413 422] : [])).uniq.sort
      {
        "operationId" => declared.id, "summary" => declared.summary, "description" => "Scope: `#{endpoint.scope}`.",
        "security" => [ { "serviceCredential" => [ endpoint.scope ] } ],
        "parameters" => [ *path_parameters(endpoint), *query_parameters(declared) ],
        "requestBody" => (endpoint.body && { "required" => true, "content" => json_content(endpoint.body) }),
        "responses" => { declared.status => answer(declared),
                         **errors.index_with { |status| { "$ref" => "#/components/responses/error-#{status}" } } }
      }.compact_blank
    end

    def answer(declared)
      return { "description" => schema(declared.response).fetch("title"), "content" => json_content(declared.response) } if declared.response.is_a?(String)

      { "description" => declared.summary, "content" => declared.response.transform_values { |description| { "schema" => { "type" => "object", "description" => description } } } }
    end

    def path_parameters(endpoint)
      return [] unless endpoint.path.include?("{id}")

      [ endpoint.path.start_with?("/cves/") ? CVE_ID : HOST_ID ]
    end

    def query_parameters(declared)
      declared.query.map { |name, (description, schema)| { "name" => name, "in" => "query", "required" => declared.required.include?(name), "description" => description, "schema" => schema } }
    end

    def json_content(schema) = { "application/json" => { "schema" => { "$ref" => "#/components/schemas/#{schema}" } } }

    def error_response(status, description)
      { "description" => description, "headers" => (RETRY_AFTER if %w[429 503].include?(status)), "content" => json_content("error.response") }.compact
    end

    # { "controller#action" => Operation }. The values a parameter takes are the controllers' own lists.
    def operations
      flag = { "type" => "string", "enum" => %w[true false] }
      host_id = { "type" => "string", "pattern" => "^[0-9]{1,18}$" }
      text = ->(description) { [ description, { "type" => "string", "maxLength" => 128 } ] }
      choice = ->(description, values) { [ description, { "type" => "string", "enum" => values } ] }
      day = ->(description) { [ description, { "type" => "string", "format" => "date" } ] }
      limit = [ "How many to return at most.", { "type" => "integer", "minimum" => 1, "maximum" => V1::ListParameters::MAX_LIMIT, "default" => V1::ListParameters::DEFAULT_LIMIT } ]
      paging = { "limit" => limit, "cursor" => [ "next_cursor of the page before.", { "type" => "string" } ] }
      findings = {
        "state" => choice.("Findings in this state; active is open and reopened.", FleetFindings::STATES.keys),
        "bucket" => choice.("Findings in this triage bucket.", FleetFindings::BUCKETS.keys),
        "severity" => choice.("Findings of this severity.", Advisory::SEVERITIES),
        "known_exploited" => [ "Whether the CVE is known to be exploited.", flag ],
        "cisa_due_before" => day.("Findings of a CVE whose due date in CISA's catalog, set for US federal agencies, is before this day. One with no date there is left out."),
        "overdue" => [ "true lists the open findings past their deadline. A finding it leaves out is not known to be on time.", { "type" => "string", "enum" => %w[true] } ],
        "package" => text.("Findings of this binary package."),
        "cve" => text.("Findings of the advisories that name this CVE."),
        **paging,
        "updated_since" => [ "updated_since of an earlier answer: what changed or was deleted since. Of the filters, only package can be used with it.", { "type" => "string" } ]
      }
      {
        "hosts#index" => Operation.new(
          id: "listHosts", summary: "Find hosts by hostname, or list the fleet", response: "hosts.response", errors: %w[422],
          query: {
            "hostname" => [ "The exact hostname. Needed unless all=true.", { "type" => "string", "maxLength" => 253 } ],
            "all" => [ "true lists every host.", { "type" => "string", "enum" => %w[true] } ],
            "include_retired" => [ "Whether retired hosts are listed too.", flag.merge("default" => "false") ],
            "limit" => [ "How many to return at most, with all=true only.", limit.last ],
            "after" => [ "next_after of the page before.", host_id ],
            "owner" => [ "Hosts with this owner, in any case, or not_set. With all=true only, as the three below.", { "type" => "string", "maxLength" => AssetContext::OWNER_MAX } ],
            "environment" => [ "Hosts in this environment, or not_set.", { "type" => "string", "maxLength" => 32 } ],
            "criticality" => choice.("Hosts of this criticality, or not_set.", [ *AssetContext::CRITICALITIES, AssetContext::NOT_SET ]),
            "internet_exposed" => choice.("Hosts said to be reachable from the internet or not, or not_set.", [ "true", "false", AssetContext::NOT_SET ])
          }
        ),
        "hosts#context" => Operation.new(id: "setHostContext", summary: "Set your host's owner, environment, criticality and internet exposure", response: "host.response", errors: %w[404 409]),
        "hosts#create" => Operation.new(id: "preregisterHost", summary: "Pre-register a host", response: "host-token.response", status: "201", errors: %w[409 503]),
        "hosts#show" => Operation.new(id: "getHost", summary: "Read a host", response: "host.response", errors: %w[404]),
        "hosts#enrollment_token" => Operation.new(id: "issueEnrollmentToken", summary: "Issue a new token for your pending host", response: "host-token.response", status: "201", errors: %w[404 409]),
        "hosts#reenroll" => Operation.new(id: "reenrollHost", summary: "Re-enroll your active host (high risk)", response: "host-token.response", status: "201", errors: %w[404 409]),
        "hosts#retire" => Operation.new(id: "retireHost", summary: "Retire your host", response: "host.response", errors: %w[404 409]),
        "compliance#show" => Operation.new(id: "getHostCompliance", summary: "Read a host's CIS-aligned summary and vulnerability counts", response: "compliance.response", errors: %w[404]),
        "findings#index" => Operation.new(id: "listFindings", summary: "List the fleet's findings, or what changed since", response: "findings.response", query: findings, errors: %w[409 422]),
        "findings#host" => Operation.new(id: "listHostFindings", summary: "List a host's findings, or what changed since", response: "host-findings.response", query: findings, errors: %w[404 409 422]),
        "deadlines#show" => Operation.new(id: "getDeadlines", summary: "Read how many days a finding with a fix may stay open, and how many are overdue", response: "deadlines.response", errors: %w[422]),
        "packages#index" => Operation.new(
          id: "listHostPackages", summary: "List a host's installed packages", response: "host-packages.response", errors: %w[404 409 422],
          query: { "name" => text.("The binary package's name."), "source" => text.("The source package's name."), "architecture" => text.("The package's architecture."), **paging }
        ),
        "sboms#show" => Operation.new(
          id: "getHostSbom", summary: "Export a host's installed packages as an SBOM", errors: %w[404 409 422],
          response: { Sbom::Cyclonedx::MEDIA_TYPE => "A CycloneDX 1.6 document.", Sbom::Spdx::MEDIA_TYPE => "An SPDX 2.3 document." },
          query: { "format" => choice.("The document's format.", Sbom::FORMATS.keys).then { |description, schema| [ description, schema.merge("default" => "cyclonedx") ] } }
        ),
        "cis_results#index" => Operation.new(
          id: "listHostCisResults", summary: "List a host's result for each CIS-aligned rule", response: "cis-results.response", errors: %w[404 422],
          query: { "result" => choice.("Rules with this result.", V1::CisResultsController::RESULTS), "severity" => choice.("Rules of this severity.", V1::CisResultsController::SEVERITIES), **paging }
        ),
        "cves#show" => Operation.new(
          id: "getCve", summary: "Say whether the fleet is affected by a CVE", response: "cve.response", errors: %w[422],
          query: { "answer" => choice.("Which hosts to list.", FleetCve::ANSWERS).then { |description, schema| [ description, schema.merge("default" => "affected") ] }, **paging }
        ),
        "cis_exceptions#index" => Operation.new(
          id: "listCisExceptions", summary: "List the exceptions to CIS-aligned rules", response: "cis-exceptions.response", errors: %w[422],
          query: { "after" => [ "next_after of the page before.", host_id ] }
        ),
        "compliance_daily_totals#index" => Operation.new(
          id: "listComplianceDailyTotals", summary: "Read the fleet's daily compliance totals", response: "compliance-daily-totals.response", required: %w[from to], errors: %w[422],
          query: { "from" => day.("The first UTC day."), "to" => day.("The last UTC day, at most #{V1::ComplianceDailyTotalsController::MAX_DAYS} days in all.") }
        )
      }
    end
  end
end
