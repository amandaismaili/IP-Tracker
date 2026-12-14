from parsing import parse_line, return_data

def test_parse_line():
    regular_data = "2026-12-19 03:55:33 SUCCESS user=mariibarra ip=234.51.511.33"
    blank_line = ""
    false_data = "fake words"


    assert parse_line(regular_data) == ('2026-12-19', '03:55:33', 'SUCCESS' , 'mariibarra', '234.51.511.33')
    assert parse_line(blank_line) == None
    assert parse_line(false_data) == None


def test_return_data(tmp_path):
    test_file = tmp_path / "logsforthetesting.log"

    test_file.write_text("tiivkdjf\n" 
        "2026-12-19 03:55:33 SUCCESS user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 13:23:44 SUCCESS user=timmari ip=111.12.221.132\n"
        "mmmmmmmro\n"
        "\n"
        "kem\n"
        "o23k\n")

    assert return_data(test_file) == [
        ("2026-12-19", "03:55:33", "SUCCESS", "mariaslz", "234.51.511.33"),
        ("2026-12-22", "13:23:44", "SUCCESS", "timmari", "111.12.221.132")
    ]