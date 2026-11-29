"""Post messages to a Slack incoming webhook."""

import json
import logging
import os
import time
import urllib.error
import urllib.request

logger = logging.getLogger(__name__)

# SSM parameter name -> webhook URL, cached for the life of the Lambda container.
_cache: dict[str, str] = {}


class DeliveryError(RuntimeError):
    pass


def webhook_url(ssm_client=None, parameter: str | None = None) -> str:
    """Resolve a webhook URL.

    With `parameter`, read that SSM SecureString. Otherwise use SLACK_WEBHOOK_URL,
    or the SSM parameter named in SLACK_WEBHOOK_PARAMETER. SSM values are cached.
    """
    if parameter is None:
        if os.environ.get("SLACK_WEBHOOK_URL"):
            return os.environ["SLACK_WEBHOOK_URL"]
        parameter = os.environ.get("SLACK_WEBHOOK_PARAMETER")
        if not parameter:
            raise DeliveryError("set SLACK_WEBHOOK_URL or SLACK_WEBHOOK_PARAMETER")
    if parameter in _cache:
        return _cache[parameter]
    if ssm_client is None:
        import boto3

        ssm_client = boto3.client("ssm")
    value = ssm_client.get_parameter(Name=parameter, WithDecryption=True)["Parameter"]["Value"]
    _cache[parameter] = value
    return value


def post(url: str, payload: dict, attempts: int = 4, timeout: float = 10.0, sleep=time.sleep):
    """POST JSON to Slack, retrying on 429 (honouring Retry-After) and 5xx."""
    body = json.dumps(payload).encode()
    delay = 1.0
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            retryable = exc.code == 429 or exc.code >= 500
            if not retryable or attempt == attempts:
                raise DeliveryError(f"Slack returned HTTP {exc.code}") from exc
            wait = float(exc.headers.get("Retry-After", delay)) if exc.headers else delay
        except urllib.error.URLError as exc:
            if attempt == attempts:
                raise DeliveryError(f"could not reach Slack: {exc.reason}") from exc
            wait = delay
        logger.warning("Slack delivery attempt %d failed, retrying in %.1fs", attempt, wait)
        sleep(wait)
        delay *= 2
    raise DeliveryError("unreachable")
