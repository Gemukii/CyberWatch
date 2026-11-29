from config import BASE_DIR, load_core_products


def test_the_shipped_product_list_loads(monkeypatch):
    monkeypatch.delenv("CORE_PRODUCTS", raising=False)

    products = load_core_products(BASE_DIR / "products.yaml")

    assert "linux" in products
    assert "openssh" in products
    # Common words would match unrelated stories.
    assert not {"exchange", "edge", "bind", "office", "teams", "wordpress", "php", "httpd", "java", "outlook"} & set(products)


def test_the_environment_replaces_the_list(monkeypatch, tmp_path):
    monkeypatch.setenv("CORE_PRODUCTS", "foo, bar")

    assert load_core_products(tmp_path / "missing.yaml") == ["foo", "bar"]


def test_the_list_can_be_turned_off(monkeypatch):
    monkeypatch.setenv("CORE_PRODUCTS", "none")

    assert load_core_products(BASE_DIR / "products.yaml") == []
