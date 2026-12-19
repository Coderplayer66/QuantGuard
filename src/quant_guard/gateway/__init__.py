"""Sidecar REST Gateway & Interactive Red-Team Console for QuantGuard."""

from .http_server import GatewayContext, create_handler_class, serve_gateway

__all__ = ["GatewayContext", "create_handler_class", "serve_gateway"]
