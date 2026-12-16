from filtering import find_attackers
from parsing import return_data

def test_find_attackers_no_attacks(tmp_path):
    test_file = tmp_path / "logsforthetesting.log"
    
    test_file.write_text("tiivkdjf\n" 
        "2026-12-19 03:55:33 SUCCESS user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 13:23:44 SUCCESS user=timmari ip=111.12.221.132\n"
        "mmmmmmmro\n"
        "\n"
        "kem\n"
        "o23k\n")

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == []


def test_find_attackers_some_attacks(tmp_path):
    test_file = tmp_path / "logswithattackerstest.log"

    test_file.write_text("2026-12-19 03:55:33 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:34 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:35 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:40 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:02 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:05 FAILED user=mariaslz ip=234.51.511.33"
        )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == ['234.51.511.33']