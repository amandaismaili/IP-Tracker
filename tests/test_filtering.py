from filtering import find_attackers
from parsing import return_data
import datetime

from filtering import Alert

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

    test_file.write_text(
        "2026-12-19 03:55:33 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:34 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:35 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:40 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:02 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:05 FAILED user=mariaslz ip=234.51.511.33"
        )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=6, first_seen=datetime.datetime(2026, 12, 19, 3, 55, 33))]


def test_exactly_five_failures(tmp_path):
    test_file = tmp_path / "exactlyfive.log"

    test_file.write_text(
        "2026-12-19 03:56:05 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:11 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:32 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:46 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:48 FAILED user=mariaslz ip=234.51.511.33\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    #assert returned_val == [(('234.51.511.33', 'mariaslz'), (5, '2026-12-19', '03:56:05'))]
    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 56, 5))]


def test_exaclty_four_failures(tmp_path):
    test_file = tmp_path / "exactlyfour.log"

    test_file.write_text(
        "2026-12-22 11:22:19 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:22 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:26 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:32 FAILED user=mariaslz ip=234.51.511.33\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == []


def test_five_over_time_limit(tmp_path):
    test_file = tmp_path / "fivefailuresover10mins.log"

    test_file.write_text(
        "2026-12-22 11:23:19 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:23:24 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:23:46 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:24:18 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:26:33 FAILED user=mariaslz ip=234.51.511.33\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == []


def test_interleaved(tmp_path):
    test_file = tmp_path / "fivefones.log"

    test_file.write_text(
        "2026-12-19 03:56:05 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:07 SUCCESS user=noahpattr ip=114.57.111.23\n"
        "2026-12-19 03:56:11 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:32 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:46 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:48 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:49 SUCCESS user=taissatrn ip=311.22.411.13\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 56, 5))]


def test_two_attackers(tmp_path):
    test_file = tmp_path / "twofaultyips.log"

    test_file.write_text(
        "2026-12-19 03:56:05 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:07 FAILED user=noahpattr ip=114.57.111.23\n"
        "2026-12-19 03:56:11 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:19 FAILED user=noahpattr ip=114.57.111.23\n"
        "2026-12-19 03:56:23 FAILED user=noahpattr ip=114.57.111.23\n"
        "2026-12-19 03:56:32 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:36 FAILED user=noahpattr ip=114.57.111.23\n"
        "2026-12-19 03:56:46 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:48 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:56:55 FAILED user=noahpattr ip=114.57.111.23\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)
    must_return = [Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 56, 5)), 
                   Alert(ip='114.57.111.23', username='noahpattr', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 56, 7))]

    assert returned_val == sorted(must_return, key = lambda a : (a.ip, a.username))


def test_120_sec_apart(tmp_path):
    test_file = tmp_path / "120secapart.log"

    test_file.write_text(
        "2026-12-22 11:22:00 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:23 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:59 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:23:38 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:24:00 FAILED user=mariaslz ip=234.51.511.33\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == []


def test_119_sec_apart(tmp_path):
    test_file = tmp_path / "119secapart.log"

    test_file.write_text(
        "2026-12-22 11:22:00 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:23 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:22:59 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:23:38 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 11:23:59 FAILED user=mariaslz ip=234.51.511.33\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 22, 11, 22, 0))]


def test_over_midnight(tmp_path):
    test_file = tmp_path / "overmidnight.log"

    test_file.write_text(
        "2026-12-22 23:59:09 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 23:59:35 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-22 23:59:48 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-23 00:00:02 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-23 00:00:16 FAILED user=mariaslz ip=234.51.511.33\n"
    )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 22, 23, 59, 9))]


def test_eight_failure_burst(tmp_path):
    test_file = tmp_path / "eightburst.log"

    test_file.write_text(
        "2026-12-19 03:55:30 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:31 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:32 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:33 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:34 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:35 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:36 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:37 FAILED user=mariaslz ip=234.51.511.33\n"
        )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=8, first_seen=datetime.datetime(2026, 12, 19, 3, 55, 30))]


def test_long_burst_keeps_first_seen(tmp_path):
    test_file = tmp_path / "longburst.log"

    test_file.write_text(
        "2026-12-19 03:00:00 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:00:10 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:00:20 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:00:30 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:00:40 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:05 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:06 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:07 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:08 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:09 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:10 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:02:11 FAILED user=mariaslz ip=234.51.511.33\n"
        )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=10, first_seen=datetime.datetime(2026, 12, 19, 3, 0, 0))]


def test_same_ip_two_accounts(tmp_path):
    test_file = tmp_path / "twoaccounts.log"

    test_file.write_text(
        "2026-12-19 03:55:30 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:31 FAILED user=timmari ip=234.51.511.33\n"
        "2026-12-19 03:55:32 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:33 FAILED user=timmari ip=234.51.511.33\n"
        "2026-12-19 03:55:34 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:35 FAILED user=timmari ip=234.51.511.33\n"
        "2026-12-19 03:55:36 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:37 FAILED user=timmari ip=234.51.511.33\n"
        "2026-12-19 03:55:38 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:39 FAILED user=timmari ip=234.51.511.33\n"
        )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [
        Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 55, 30)),
        Alert(ip='234.51.511.33', username='timmari', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 55, 31)),
    ]


def test_shuffled_order(tmp_path):
    test_file = tmp_path / "shuffled.log"

    test_file.write_text(
        "2026-12-19 03:55:34 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:30 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:33 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:31 FAILED user=mariaslz ip=234.51.511.33\n"
        "2026-12-19 03:55:32 FAILED user=mariaslz ip=234.51.511.33\n"
        )

    data = return_data(test_file)
    returned_val = find_attackers(data)

    assert returned_val == [Alert(ip='234.51.511.33', username='mariaslz', failure_count=5, first_seen=datetime.datetime(2026, 12, 19, 3, 55, 30))]