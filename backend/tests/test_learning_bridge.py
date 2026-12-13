"""Learning Center: saved written answers, topic -> scenario practice links and the glossary."""
from app.simulation.scenarios import BY_KEY as SCENARIOS
from app.training import learning


def test_practice_links_point_at_real_scenarios():
    assert set(learning.PRACTICE) == set(learning.BY_KEY)
    for keys in learning.PRACTICE.values():
        assert keys and all(k in SCENARIOS for k in keys)


def test_written_answers_are_saved_per_user(analyst_client, lead_client):
    client = analyst_client
    t = client.get("/api/learning/topics/siem").json()
    q = t["written"][0]
    assert q["saved"] is None and "model_answer" not in q
    assert [p["key"] for p in t["practice"]] == ["SCN-12", "SCN-02"]

    url = f"/api/learning/topics/siem/written/{q['id']}"
    assert client.put(url + "/covered", json={"covered": [0]}).status_code == 409
    r = client.post(url, json={"answer": "SIEM logları bir yerə toplayır və korrelyasiya edir"})
    assert r.status_code == 200 and r.json()["model_answer"]
    assert client.put(url + "/covered", json={"covered": [0, 0]}).json() == {"covered": [0]}
    assert client.put(url + "/covered", json={"covered": [99]}).status_code == 422

    saved = client.get("/api/learning/topics/siem").json()["written"][0]["saved"]
    assert saved["answer"].startswith("SIEM logları") and saved["covered"] == [0] and saved["key_points"]

    # Rewriting clears the self-assessment; another analyst sees nothing of it.
    client.post(url, json={"answer": "Yeni cavab: SIEM alert yaradır və analitik araşdırır"})
    again = client.get("/api/learning/topics/siem").json()["written"][0]["saved"]
    assert again["answer"].startswith("Yeni cavab") and again["covered"] == []
    assert lead_client.get("/api/learning/topics/siem").json()["written"][0]["saved"] is None


def test_glossary_merges_terms_from_topics(analyst_client):
    client = analyst_client
    items = client.get("/api/learning/glossary").json()["items"]
    assert len(items) > 20
    terms = [i["term"].lower() for i in items]
    assert terms == sorted(terms) and len(terms) == len(set(terms))
    assert all(i["topics"] and i["definitions"] for i in items)
