from pathlib import Path

from camoucore import CHROMIUM, Product

PRODUCT = Product('crimson', 'Crimson', CHROMIUM, package=Path(__file__).parent)
