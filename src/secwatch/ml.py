# Creator: Felix
"""PyTorch-based anomaly detection helpers for SecWatch."""

from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)


def _lazy_import_torch():
    try:
        import torch  # type: ignore
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise ImportError(
            "PyTorch is required for ML detectors. "
            "Install with `pip install secwatch[ml]`."
        ) from exc
    return torch


DEFAULT_FEATURES: Tuple[str, ...] = (
    "status",
    "is_error",
    "is_server_error",
    "request_length",
    "path_depth",
    "has_query",
    "query_arg_count",
    "user_agent_length",
    "referrer_length",
    "method_get",
    "method_post",
    "method_put",
    "method_other",
    "size",
    "hour_of_day",
)


@dataclass
class FeatureVector:
    tensor: "torch.Tensor"
    names: List[str]
    values: Mapping[str, float]


class RequestFeatureExtractor:
    """Translate parsed log entries into ML-ready feature vectors."""

    def __init__(self, feature_names: Optional[Iterable[str]] = None) -> None:
        self.feature_names = list(feature_names or DEFAULT_FEATURES)

    def extract(self, entry: Mapping[str, object]) -> FeatureVector:
        torch = _lazy_import_torch()
        feature_map = self._build_feature_map(entry)
        vector = [float(feature_map.get(name, 0.0)) for name in self.feature_names]
        tensor = torch.tensor(vector, dtype=torch.float32)
        return FeatureVector(
            tensor=tensor,
            names=list(self.feature_names),
            values={name: float(feature_map.get(name, 0.0)) for name in self.feature_names},
        )

    def _build_feature_map(self, entry: Mapping[str, object]) -> Dict[str, float]:
        request_line = str(entry.get("request") or "")
        method, path = self._split_request(request_line)
        status = self._coerce_int(entry.get("status"))
        size = self._coerce_int(entry.get("size"))
        user_agent = str(entry.get("user_agent") or "")
        referrer = str(entry.get("referrer") or "")
        path_depth = path.strip("/").count("/") + 1 if path else 0
        has_query = 1.0 if "?" in path else 0.0
        query_arg_count = 0.0
        if "?" in path:
            query_arg_count = float(
                len([segment for segment in path.split("?", 1)[1].split("&") if segment])
            )
        timestamp = entry.get("timestamp")
        hour_of_day = 0.0
        if isinstance(timestamp, dt.datetime):
            hour_of_day = float(timestamp.hour)

        return {
            "status": float(status or 0),
            "is_error": 1.0 if status and status >= 400 else 0.0,
            "is_server_error": 1.0 if status and status >= 500 else 0.0,
            "request_length": float(len(request_line)),
            "path_depth": float(path_depth),
            "has_query": has_query,
            "query_arg_count": query_arg_count,
            "user_agent_length": float(len(user_agent)),
            "referrer_length": float(len(referrer)),
            "method_get": 1.0 if method == "GET" else 0.0,
            "method_post": 1.0 if method == "POST" else 0.0,
            "method_put": 1.0 if method == "PUT" else 0.0,
            "method_other": 1.0
            if method not in {"GET", "POST", "PUT", ""}
            else 0.0,
            "size": float(size or 0),
            "hour_of_day": hour_of_day,
        }

    @staticmethod
    def _split_request(request_line: str) -> Tuple[str, str]:
        parts = request_line.split()
        if len(parts) >= 2:
            return parts[0].upper(), parts[1]
        if len(parts) == 1:
            return parts[0].upper(), ""
        return "", ""

    @staticmethod
    def _coerce_int(value: object) -> Optional[int]:
        try:
            return int(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None


class MLModelRunner:
    """Wrap a PyTorch model used for anomaly scoring."""

    def __init__(
        self,
        model_path: Optional[str],
        input_size: int,
        *,
        threshold: float = 0.65,
        device: Optional[str] = None,
    ) -> None:
        self.model_path = Path(model_path) if model_path else None
        self.threshold = threshold
        self.torch = _lazy_import_torch()
        self.device = self._resolve_device(device)
        self.model = self._load_model(input_size)

    def score(self, features: FeatureVector) -> float:
        tensor = features.tensor.to(self.device)
        if tensor.ndim == 1:
            tensor = tensor.unsqueeze(0)
        with self.torch.no_grad():
            output = self.model(tensor)
            if output.ndim > 1 and output.shape[1] != 1:
                output = output.mean(dim=1, keepdim=True)
            probability = self.torch.sigmoid(output)
            return float(probability.squeeze().cpu().item())

    def _resolve_device(self, device: Optional[str]):
        if device:
            return self.torch.device(device)
        return self.torch.device(
            "cuda" if self.torch.cuda.is_available() else "cpu"
        )

    def _load_model(self, input_size: int):
        torch = self.torch
        model = None
        if self.model_path and self.model_path.exists():
            try:
                model = torch.jit.load(
                    str(self.model_path),
                    map_location=self.device,
                )
                logger.info("Loaded TorchScript model from %s", self.model_path)
            except Exception:
                logger.info(
                    "Falling back to state_dict load for %s",
                    self.model_path,
                )
                model = self._build_baseline_model(input_size)
                state_dict = torch.load(
                    str(self.model_path),
                    map_location=self.device,
                )
                try:
                    model.load_state_dict(state_dict)
                except Exception:
                    logger.warning(
                        "Model state at %s incompatible with baseline architecture; "
                        "continuing with freshly initialised weights.",
                        self.model_path,
                    )
        if model is None:
            model = self._build_baseline_model(input_size)
            logger.info("Using built-in baseline anomaly model")
        return model.to(self.device).eval()

    def _build_baseline_model(self, input_size: int):
        torch = self.torch
        hidden = max(8, input_size * 2)
        return torch.nn.Sequential(
            torch.nn.Linear(input_size, hidden),
            torch.nn.ReLU(),
            torch.nn.Linear(hidden, max(4, hidden // 2)),
            torch.nn.ReLU(),
            torch.nn.Linear(max(4, hidden // 2), 1),
        )
