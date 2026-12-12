def parse_line(line):
    try:
        date, time, status, userPlc, ipPlc = line.split()
        _, user = userPlc.split("=")
        _, ip = ipPlc.split("=")
        return date, time, status, user, ip #returns a tuple
    except Exception:
        return None

def return_data():
    total_data = []
    for line in open("auth.log"):
        print(parse_line(line)) #to be deleted after finishing parsing.py
        
        if line is not None:
            total_data.append(line)

    return total_data