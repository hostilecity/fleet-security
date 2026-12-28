module OperatorApi
  module V1
    # GET /hosts/:id/sbom (SBOM-EXPORT #570, FR-6.7): the host's installed packages as a CycloneDX 1.6 document, or an SPDX 2.3
    # one with format=spdx. Any host, retired included. A host whose packages are not known is 409 sbom_unavailable with the
    # reason (HostSbom), never an empty document. Limited apart, and lower, beside the limit on every read: a long one is work.
    class SbomsController < BaseController
      include ListParameters

      requires_scope "sbom:read", :show
      limits_rate "operator_sbom", OperatorApi.config.sbom_rate_limit, by: -> { current_credential.key_id }, store: OperatorApi.read_rate_limiter, only: :show

      def show
        format = choice(list_query("format"), "format", Sbom::FORMATS.keys) || "cyclonedx"
        sbom = HostSbom.find(params[:id].to_i) or raise OperatorApi::NotFound
        raise OperatorApi::SbomUnavailable.new(sbom.unavailable) if sbom.unavailable

        document = Sbom.document(format, sbom)
        # Not kept by a cache, and so not read whole for an ETag (Rack::ETag).
        response.set_header("Cache-Control", "no-store")
        response.set_header("Content-Type", document.class::MEDIA_TYPE)
        self.response_body = document
      end
    end
  end
end
