"""Structured PDF security report generation using ReportLab."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_BAND_COLORS = {
    "High": colors.HexColor("#DC2626"),
    "Medium": colors.HexColor("#D97706"),
    "Low": colors.HexColor("#059669"),
}


def make_pdf(result: dict) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=36,
        bottomMargin=36,
        title="ThreatLens Security Analysis Report",
    )
    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0F172A")
    slate = colors.HexColor("#475569")
    border = colors.HexColor("#CBD5E1")
    tint = colors.HexColor("#F8FAFC")
    band = result.get("risk_band", "Low")
    band_color = _BAND_COLORS.get(band, navy)

    title_style = ParagraphStyle(
        "TLHeaderTitle",
        parent=styles["Title"],
        fontSize=17,
        leading=21,
        textColor=colors.white,
        alignment=0,
    )
    subtitle_style = ParagraphStyle(
        "TLHeaderSub",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#CBD5E1"),
    )
    section_style = ParagraphStyle(
        "TLSection",
        parent=styles["Heading3"],
        fontSize=11,
        leading=14,
        textColor=navy,
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "TLBody",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
    )
    caption_style = ParagraphStyle(
        "TLCaption",
        parent=styles["Italic"],
        fontSize=8.5,
        leading=12,
        textColor=slate,
    )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header_table = Table(
        [
            [Paragraph("ThreatLens — Security Analysis Report", title_style)],
            [Paragraph(f"Offline-First Hybrid Threat Assessment  |  Generated {generated_at}", subtitle_style)],
        ],
        colWidths=[515],
    )
    header_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), navy),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (0, 0), 12),
                ("BOTTOMPADDING", (0, 0), (0, 0), 2),
                ("TOPPADDING", (0, 1), (0, 1), 0),
                ("BOTTOMPADDING", (0, 1), (0, 1), 12),
            ]
        )
    )

    url_score_text = f"{result['url_score']} / 100" if result.get("url_score") is not None else "Not analysed"
    summary_rows = [
        [
            Paragraph("<b>Risk Score</b>", body_style),
            Paragraph(f"<b>{result['risk_score']} / 100 ({escape(str(band))} Risk)</b>", ParagraphStyle("Band", parent=body_style, textColor=band_color)),
            Paragraph("<b>Input Type</b>", body_style),
            Paragraph(escape(str(result.get("input_type", ""))), body_style),
        ],
        [
            Paragraph("<b>Category</b>", body_style),
            Paragraph(escape(str(result.get("category", ""))), body_style),
            Paragraph("<b>Top Class Score</b>", body_style),
            Paragraph(f"{float(result.get('confidence', 0.0)):.1f}%", body_style),
        ],
        [
            Paragraph("<b>Text Threat Score</b>", body_style),
            Paragraph(f"{result.get('text_score', 0)} / 100", body_style),
            Paragraph("<b>URL Structural Score</b>", body_style),
            Paragraph(url_score_text, body_style),
        ],
        [
            Paragraph("<b>Detection Model</b>", body_style),
            Paragraph(escape(str(result.get("model_name", "Unknown"))), body_style),
            Paragraph("<b>Engine Type</b>", body_style),
            Paragraph(escape(str(result.get("model_type", "Hybrid"))), body_style),
        ],
    ]
    summary_table = Table(summary_rows, colWidths=[95, 162, 105, 153])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), tint),
                ("BACKGROUND", (2, 0), (2, -1), tint),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )

    preview_text = escape(str(result.get("input_preview") or "")) or "N/A"
    preview_box = Table([[Paragraph(preview_text, body_style)]], colWidths=[515])
    preview_box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), tint),
                ("BOX", (0, 0), (-1, -1), 0.6, border),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )

    ind_rows = [[Paragraph("<b>#</b>", ParagraphStyle("H", parent=body_style, textColor=colors.white)),
                 Paragraph("<b>Observed Indicator / Rationale</b>", ParagraphStyle("H2", parent=body_style, textColor=colors.white))]]
    for idx, item in enumerate(result.get("indicators", []), start=1):
        ind_rows.append([Paragraph(str(idx), body_style), Paragraph(escape(str(item)), body_style)])

    ind_table = Table(ind_rows, colWidths=[35, 480])
    ind_style = [
        ("BACKGROUND", (0, 0), (-1, 0), navy),
        ("GRID", (0, 0), (-1, -1), 0.4, border),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]
    for row_idx in range(1, len(ind_rows)):
        if row_idx % 2 == 0:
            ind_style.append(("BACKGROUND", (0, row_idx), (-1, row_idx), tint))
    ind_table.setStyle(TableStyle(ind_style))

    story = [
        header_table,
        Spacer(1, 12),
        Paragraph("Assessment Summary", section_style),
        summary_table,
        Spacer(1, 10),
        Paragraph("Submitted Content (Preview)", section_style),
        preview_box,
        Spacer(1, 10),
        Paragraph("Detection Indicators", section_style),
        ind_table,
    ]

    url_details = result.get("url_details")
    if url_details and isinstance(url_details, dict):
        feats = url_details.get("features", {})
        url_rows = [
            [Paragraph("<b>Hostname</b>", body_style), Paragraph(escape(str(url_details.get("host", ""))), body_style)],
            [Paragraph("<b>HTTPS</b>", body_style), Paragraph("Yes" if feats.get("https") else "No", body_style)],
            [Paragraph("<b>IP Host / Punycode</b>", body_style), Paragraph(f"IP={bool(feats.get('ip_host'))}, Punycode={bool(feats.get('punycode'))}", body_style)],
            [Paragraph("<b>Subdomains / Hyphens</b>", body_style), Paragraph(f"Subdomains={feats.get('subdomain_count', 0)}, Hyphens={feats.get('hyphen_count', 0)}", body_style)],
        ]
        url_table = Table(url_rows, colWidths=[140, 375])
        url_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), tint),
                    ("GRID", (0, 0), (-1, -1), 0.4, border),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story += [Spacer(1, 10), Paragraph("URL Technical Summary", section_style), url_table]

    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()
