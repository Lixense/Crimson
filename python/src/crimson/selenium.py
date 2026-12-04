"""Crimson Selenium WebDriver adapter re-exports."""

from camouwolf.selenium import (
    SELENIUM_EXCLUDE_SWITCHES,
    CrimsonChrome,
    SeleniumLaunchSpec,
    build_selenium_options,
    build_selenium_spec,
)

__all__ = [
    "CrimsonChrome",
    "SELENIUM_EXCLUDE_SWITCHES",
    "SeleniumLaunchSpec",
    "build_selenium_options",
    "build_selenium_spec",
]
