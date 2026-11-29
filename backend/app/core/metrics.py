"""Prometheus metrics exporter and OpenTelemetry tracing initialization."""

from __future__ import annotations

import logging
import threading
from collections import defaultdict

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)


class MetricsRegistry:
    """Thread-safe Prometheus text exposition metrics registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._hist_sum: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._hist_count: dict[tuple[str, tuple[tuple[str, str], ...]], int] = defaultdict(int)
        self._descriptions: dict[str, tuple[str, str]] = {}

    def register(self, name: str, metric_type: str, help_text: str) -> None:
        self._descriptions[name] = (metric_type, help_text)

    @staticmethod
    def _label_key(labels: dict[str, str] | None) -> tuple[tuple[str, str], ...]:
        if not labels:
            return ()
        return tuple(sorted((str(k), str(v)) for k, v in labels.items()))

    def inc_counter(self, name: str, value: float = 1.0, labels: dict[str, str] | None = None) -> None:
        with self._lock:
            self._counters[(name, self._label_key(labels))] += value

    def set_gauge(self, name: str, value: float, labels: dict[str, str] | None = None) -> None:
        with self._lock:
            self._gauges[(name, self._label_key(labels))] = value

    def observe_duration(
        self, name: str, duration_seconds: float, labels: dict[str, str] | None = None
    ) -> None:
        with self._lock:
            key = (name, self._label_key(labels))
            self._hist_sum[key] += duration_seconds
            self._hist_count[key] += 1

    @staticmethod
    def _format_labels(label_tuple: tuple[tuple[str, str], ...]) -> str:
        if not label_tuple:
            return ""
        parts = [f'{k}="{v.replace(chr(34), chr(92) + chr(34))}"' for k, v in label_tuple]
        return "{" + ",".join(parts) + "}"

    def render_prometheus(self) -> str:
        """Render all registered and recorded metrics in Prometheus 0.0.4 text format."""
        lines: list[str] = []
        emitted_headers: set[str] = set()

        with self._lock:
            for (name, labels), val in sorted(self._counters.items()):
                if name not in emitted_headers:
                    _, help_text = self._descriptions.get(name, ("counter", name))
                    lines.append(f"# HELP {name} {help_text}")
                    lines.append(f"# TYPE {name} counter")
                    emitted_headers.add(name)
                lines.append(f"{name}{self._format_labels(labels)} {val}")

            for (name, labels), val in sorted(self._gauges.items()):
                if name not in emitted_headers:
                    _, help_text = self._descriptions.get(name, ("gauge", name))
                    lines.append(f"# HELP {name} {help_text}")
                    lines.append(f"# TYPE {name} gauge")
                    emitted_headers.add(name)
                lines.append(f"{name}{self._format_labels(labels)} {val}")

            for (name, labels), total in sorted(self._hist_sum.items()):
                if name not in emitted_headers:
                    _, help_text = self._descriptions.get(name, ("summary", name))
                    lines.append(f"# HELP {name} {help_text}")
                    lines.append(f"# TYPE {name} summary")
                    emitted_headers.add(name)
                lbl = self._format_labels(labels)
                lines.append(f"{name}_sum{lbl} {total}")
                lines.append(f"{name}_count{lbl} {self._hist_count[(name, labels)]}")

        return "\n".join(lines) + "\n"


metrics = MetricsRegistry()
metrics.register("cloudsentinel_http_requests_total", "counter", "Total HTTP requests processed")
metrics.register(
    "cloudsentinel_http_request_duration_seconds",
    "summary",
    "HTTP request latency in seconds",
)
metrics.register("cloudsentinel_scans_total", "counter", "Total cloud discovery and security scans")
metrics.register("cloudsentinel_findings_detected_total", "counter", "Total findings detected")
metrics.register("cloudsentinel_incidents_created_total", "counter", "Total security incidents created")
metrics.register("cloudsentinel_remediations_total", "counter", "Total remediations executed")


def setup_opentelemetry(settings: Settings | None = None) -> None:
    """Configure OpenTelemetry TracerProvider when OTEL_ENABLED is true."""
    cfg = settings or get_settings()
    if not cfg.otel_enabled:
        return
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
            OTLPSpanExporter,
        )
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        resource = Resource.create(
            {"service.name": "cloudsentinel-api", "deployment.environment": cfg.app_env}
        )
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(endpoint=cfg.otel_exporter_otlp_endpoint, insecure=True)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        logger.info("OpenTelemetry tracing configured for %s", cfg.otel_exporter_otlp_endpoint)
    except Exception as exc:
        logger.warning("OpenTelemetry initialization skipped: %s", exc)
