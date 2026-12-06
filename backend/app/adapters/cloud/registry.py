"""Registry resolving cloud provider identifiers to adapter instances."""

from __future__ import annotations

from app.adapters.cloud.aws import AWSCloudAdapter
from app.adapters.cloud.azure import AzureCloudAdapter
from app.adapters.cloud.base import CloudProviderAdapter
from app.adapters.cloud.demo import DemoCloudAdapter
from app.adapters.cloud.gcp import GCPCloudAdapter

_ADAPTERS: dict[str, CloudProviderAdapter] = {
    "aws": AWSCloudAdapter(),
    "azure": AzureCloudAdapter(),
    "gcp": GCPCloudAdapter(),
    "demo": DemoCloudAdapter(),
}


def get_cloud_adapter(provider: str) -> CloudProviderAdapter:
    """Return the adapter instance for a given cloud provider."""
    key = provider.strip().lower()
    adapter = _ADAPTERS.get(key)
    if adapter is None:
        raise ValueError(f"Unsupported cloud provider: {provider}")
    return adapter


def register_cloud_adapter(provider: str, adapter: CloudProviderAdapter) -> None:
    """Register an additional cloud provider adapter without modifying core engine code."""
    _ADAPTERS[provider.strip().lower()] = adapter


def list_supported_providers() -> list[str]:
    return sorted(_ADAPTERS.keys())
