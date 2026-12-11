from threatguard.ml.feature_extractor import FEATURE_NAMES, extract_features


def test_feature_vector_fixed_length():
    v = extract_features("http://192.0.2.1:8080/login?x=1")
    assert len(v) == len(FEATURE_NAMES) == 20
    assert all(isinstance(x, float) for x in v)


def test_trainer_rejects_tiny_dataset(tmp_path):
    import pytest
    from threatguard.ml.train_model import train
    p = tmp_path / "tiny.csv"
    p.write_text("url,label\nhttps://example.com,0\nhttp://bad.example-login.xyz,1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        train(p)
