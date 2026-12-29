def parse_line(line):
    try:
        date, time, status, userPlc, ipPlc = line.split()
        _, user = userPlc.split("=")
        _, ip = ipPlc.split("=")
        return date, time, status, user, ip #returns a tuple
    except Exception:
        return None

def return_data(filename):
    total_data = []
    garbage = 0
    for line in open(filename):
        
        if parse_line(line) is not None:
            total_data.append(parse_line(line))

        else:
            garbage += 1
            
    return total_data  #returns a list

parsed_data = return_data("auth.log") #parsed data is a group of tuples