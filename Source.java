import java.util.*;

public class Source {
    static List<List<Integer>> tree;
    static int[] tax;
    static int[][] journeys;
    static int n;

    public static void main(String[] args) {
        Scanner in = new Scanner(System.in);
        
       
        n = in.nextInt();
        int x = in.nextInt();
        in.nextInt(); 
        
        
        tree = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            tree.add(new ArrayList<>());
        }
        for (int i = 0; i < x; i++) {
            int a = in.nextInt();
            int b = in.nextInt();
            tree.get(a).add(b);
            tree.get(b).add(a);
        }
        
     
        int y = in.nextInt();
        tax = new int[y];
        for (int i = 0; i < y; i++) {
            tax[i] = in.nextInt();
        }
        
        
        int z = in.nextInt();
        in.nextInt(); // skip the 2
        journeys = new int[z][2];
        for (int i = 0; i < z; i++) {
            journeys[i][0] = in.nextInt();
            journeys[i][1] = in.nextInt();
        }
        
 
        int[][] pathNodes = new int[n][n];
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                if (i != j) {
                    pathNodes[i][j] = getPathNodes(i, j);
                }
            }
        }
        
        int minTotal = Integer.MAX_VALUE;
        for (int mask = 0; mask < (1 << n); mask++) {
         
            boolean valid = true;
            for (int i = 0; i < n && valid; i++) {
                if ((mask & (1 << i)) != 0) {
                    for (int neighbor : tree.get(i)) {
                        if ((mask & (1 << neighbor)) != 0) {
                            valid = false;
                            break;
                        }
                    }
                }
            }
            if (!valid) continue;
            
           
            int total = 0;
            for (int[] journey : journeys) {
                int start = journey[0];
                int end = journey[1];
                int nodes = pathNodes[start][end];
                int journeyTax = 0;
                for (int i = 0; i < n; i++) {
                    if ((nodes & (1 << i)) != 0) {
                        if ((mask & (1 << i)) != 0) {
                            journeyTax += tax[i] / 2;
                        } else {
                            journeyTax += tax[i];
                        }
                    }
                }
                total += journeyTax;
            }
            if (total < minTotal) {
                minTotal = total;
            }
        }
        
        System.out.println(minTotal);
    }
    

    private static int getPathNodes(int start, int end) {
        int[] parent = new int[n];
        Arrays.fill(parent, -1);
        Queue<Integer> queue = new LinkedList<>();
        queue.add(start);
        parent[start] = start;
        
        while (!queue.isEmpty()) {
            int current = queue.poll();
            if (current == end) break;
            
            for (int neighbor : tree.get(current)) {
                if (parent[neighbor] == -1) {
                    parent[neighbor] = current;
                    queue.add(neighbor);
                }
            }
        }
        
     
        int nodes = 0;
        int current = end;
        while (current != start) {
            nodes |= (1 << current);
            current = parent[current];
        }
        nodes |= (1 << start);
        return nodes;
    }
}