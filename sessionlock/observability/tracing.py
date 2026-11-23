"""OpenTelemetry tracing setup for SessionLock."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Dict, Optional

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.requests import RequestsInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.instrumentation.redis import RedisInstrumentor
from opentelemetry.instrumentation.psycopg2 import Psycopg2Instrumentor
from opentelemetry.instrumentation.sqlite3 import SQLite3Instrumentor
from opentelemetry.sdk.resources import Resource, SERVICE_NAME
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter


def setup_tracing(
    service_name: str = "sessionlock",
    jaeger_endpoint: str = "http://localhost:14268/api/traces",
    otlp_endpoint: str = None,
    console_export: bool = False,
) -> trace.Tracer:
    """Initialize OpenTelemetry tracing."""
    
    resource = Resource.create({SERVICE_NAME: service_name})
    provider = TracerProvider(resource=resource)
    
    # OTLP exporter (for Jaeger, Grafana Tempo, etc.)
    if otlp_endpoint:
        otlp_exporter = OTLPSpanExporter(endpoint=otlp_endpoint)
        provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
    elif jaeger_endpoint:
        # Default to OTLP endpoint for Jaeger
        otlp_exporter = OTLPSpanExporter(endpoint="http://localhost:4317")
        provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
    
    # Console exporter for debugging
    if console_export:
        provider.add_span_processor(BatchSpanProcessor(ConsoleSpanExporter()))
    
    trace.set_tracer_provider(provider)
    
    # Auto-instrument libraries
    FastAPIInstrumentor().instrument()
    RequestsInstrumentor().instrument()
    HTTPXClientInstrumentor().instrument()
    RedisInstrumentor().instrument()
    Psycopg2Instrumentor().instrument()
    SQLite3Instrumentor().instrument()
    
    return trace.get_tracer(service_name)


def get_tracer(name: str = "sessionlock") -> trace.Tracer:
    """Get tracer instance."""
    return trace.get_tracer(name)


@contextmanager
def trace_operation(
    tracer: trace.Tracer,
    name: str,
    attributes: Dict[str, Any] = None,
    kind: trace.SpanKind = trace.SpanKind.INTERNAL,
):
    """Context manager for tracing an operation."""
    with tracer.start_as_current_span(name, kind=kind) as span:
        if attributes:
            for key, value in attributes.items():
                span.set_attribute(key, value)
        try:
            yield span
        except Exception as e:
            span.record_exception(e)
            span.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
            raise


def add_span_attributes(attributes: Dict[str, Any]):
    """Add attributes to current span."""
    span = trace.get_current_span()
    if span:
        for key, value in attributes.items():
            span.set_attribute(key, value)


def set_span_status(status: trace.StatusCode, message: str = ""):
    """Set status on current span."""
    span = trace.get_current_span()
    if span:
        span.set_status(trace.Status(status, message))