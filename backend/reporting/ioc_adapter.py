from backend.enrichment.models import (
    IOCEnrichment,
    GeoData,
    VirusTotalData,
    AbuseIPData,
)


def build_report_iocs(db_iocs):
    """
    Convert database IOCEnrichment objects into the
    reporting IOCEnrichment dataclass.
    """

    result = []

    for ioc in db_iocs:

        geo = GeoData(**(ioc.geo_data or {}))
        vt = VirusTotalData(**(ioc.vt_data or {}))
        abuse = AbuseIPData(**(ioc.abuse_data or {}))

        result.append(
            IOCEnrichment(
                ip=ioc.ip,
                risk_level=ioc.risk_level,
                geo=geo,
                vt=vt,
                abuse=abuse,
            )
        )

    return result
