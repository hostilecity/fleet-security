# The operator API's OpenAPI document (OPS-METRICS #580, ADR 0045).
namespace :operator_api do
  desc "Write docs/api/operator/openapi.json from the routes, the controllers and the schemas (in a checkout, after changing any of them)"
  task openapi: :environment do
    OperatorApi::OpenApi.file.write(OperatorApi::OpenApi.text)
    puts "Wrote #{OperatorApi::OpenApi.file}"
  end
end
