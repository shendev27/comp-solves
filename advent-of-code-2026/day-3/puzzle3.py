#so im basically guessing that we need a 2x2 function and another one for checking squares

map = []

with open("test.txt", "r") as file:
    for line in file:
        temp_map = []
        for i in range(len(line)):
            temp_map.append(line[i].strip())
        map.append(temp_map)

#print(map)

def tbt(x,y):
    if (x+1) == len(map[0]):
        return 0
    elif (y+1) == len(map):
        return 0

